///|
priv enum Payload {
  Ram(Value)
  Disk(Int64, Int32, Label)
}

///|
fn Broker::handle(b : Broker, raw : String, label : Label) -> String raise {
  guard b.key is Some(secret) else { fail("RANDOM_UNAVAILABLE") }
  if b.sid != "" {
    return signed_cap(secret, b.sid, raw, label, label.provenance)
  }
  let raw = if label.provenance == "root" {
    raw
  } else {
    label.provenance + "|" + raw
  }
  let body = @utf8.encode(
    @json.to_json((label.level, label.readers, raw)).stringify(),
  )
  "cap://" + @hex.encode(@hmac.sum(Sha256, key=secret, body))
}

// A session owns a single anonymous spill file. Unlink before writing payloads.

///|
async fn Broker::file(b : Broker) -> @fs.File {
  if b.spill is Some(f) {
    return f
  }
  let path = @env.get_env_var("TMPDIR").unwrap_or("/tmp") +
    "/actp-" +
    random_id()
  let f = @fs.open(
    path,
    mode=ReadWrite,
    create_mode=CreateNew,
    permission=0o600,
  )
  errdefer f.close()
  @fs.remove(path)
  b.spill = Some(f)
  f
}

///|
async fn Broker::save(b : Broker, v : Value) -> String {
  let raw = v.data.stringify()
  let id = b.handle(raw, v.label)
  if b.heap.contains(id) {
    return id
  }
  let bytes = @utf8.encode(raw)
  let size = bytes.length()
  guard b.heap.length() < 4096 else { fail("BUDGET_EXCEEDED") }
  if size <= b.ram_limit - b.bytes {
    b.bytes += size
    b.heap[id] = Ram(v)
  } else {
    guard size <= b.disk_limit - b.disk_bytes else { fail("BUDGET_EXCEEDED") }
    let offset = b.disk_bytes.to_int64()
    b.file().at(offset).write(bytes)
    b.disk_bytes += size
    b.heap[id] = Disk(offset, size, v.label)
  }
  if b.ttl > 0UL {
    b.expires[id] = Json::number((@env.now() + b.ttl).to_double())
  }
  id
}

///|
async fn Broker::resolve(b : Broker, key : String) -> Value {
  let id = if key.has_prefix("$") {
    let idx = integer(parse_json(key[1:].to_owned())) catch {
      _ => fail("CAP_FORGERY_DETECTED")
    }
    guard idx >= 0 &&
      idx < b.max_registers &&
      key == "$" + idx.to_string() &&
      b.regs.get(idx) is Some(h) else {
      fail("CAP_FORGERY_DETECTED")
    }
    h
  } else {
    key
  }
  if b.expires.get(id) is Some(expiry) &&
    cmp(expiry, Json::number(@env.now().to_double())) <= 0 {
    fail("INVALID_HANDLE")
  }
  let v = match b.heap.get(id) {
    Some(Ram(x)) => x
    Some(Disk(offset, size, label)) => {
      let raw = @utf8.decode(b.file().at(offset).read_exactly(size))
      guard b.handle(raw, label) == id else { fail("INVALID_HANDLE") }
      { data: parse_json(raw), label, }
    }
    None => b.read_cas(id)
  }
  guard v.label.allows(b.caller) else { fail("IFC_CONFIDENTIALITY_BLOCK") }
  v
}

///|
pub fn Broker::close(b : Broker) -> Unit {
  if b.spill is Some(f) {
    f.close()
    b.spill = None
  }
  if b.lease is Some(lock) {
    lock.close()
    b.lease = None
  }
  b.release_execution()
  b.expires.clear()
  b.heap.clear()
  b.cache.clear()
  b.regs.clear()
  b.bytes = 0
  b.disk_bytes = 0
  b.closed = true
}

///|
async fn Broker::expire(b : Broker) -> Unit {
  let now = Json::number(@env.now().to_double())
  for id in b.expires.keys().collect() {
    if cmp(b.expires[id], now) <= 0 {
      if b.sid != "" {
        let db = database(b.home + "/cas.db", true)
        defer db.close()
        db.exec("BEGIN IMMEDIATE")
        db.exec(
          "DELETE FROM cas_objects WHERE session_id=? AND cid IN (SELECT cid FROM cas_meta WHERE session_id=? AND handle=?)",
          params=[b.sid, b.sid, id],
        )
        db.exec("DELETE FROM cas_meta WHERE session_id=? AND handle=?", params=[
          b.sid,
          id,
        ])
        db.exec("COMMIT")
      }
      if b.heap.get(id) is Some(Ram(v)) {
        b.bytes -= @utf8.encode(v.data.stringify()).length()
      }
      b.heap.remove(id)
      b.expires.remove(id)
    }
  }
}
