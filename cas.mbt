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
  let f = anonymous_spill()
  b.spill = Some(f)
  f
}

///|
async fn anonymous_spill() -> @fs.File {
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
  f
}

///|
async fn Broker::spill_value(b : Broker, id : String, v : Value) -> Unit {
  let bytes = @utf8.encode(cas_json(v.data))
  let size = bytes.length()
  guard size <= b.disk_limit - b.disk_bytes else { fail("BUDGET_EXCEEDED") }
  let offset = b.disk_bytes.to_int64()
  b.file().at(offset).write(bytes)
  b.spill_events += 1
  b.disk_bytes += size
  b.heap[id] = Disk(offset, size, {
    ..v.label,
    readers: v.label.readers.copy(),
  })
}

///|
async fn Broker::spill_entry(b : Broker, id : String) -> Unit {
  b.expire()
  if !b.pins.contains(id) && b.heap.get(id) is Some(Ram(v)) {
    b.spill_value(id, v)
    b.bytes -= @utf8.encode(v.data.stringify()).length()
  }
}

///|
async fn Broker::save(b : Broker, v : Value, pin~ : Bool = false) -> String {
  let raw = cas_json(v.data)
  let id = b.handle(raw, v.label)
  let size = @utf8.encode(raw).length()
  if size > b.disk_limit {
    b.reject(
      "OBJECT_TOO_LARGE",
      "Payload (" +
      size.to_string() +
      " bytes) exceeds max CAS budget (" +
      b.disk_limit.to_string() +
      " bytes).",
    )
  }
  if pin && size > b.ram_limit {
    fail("RAM_BUDGET_EXCEEDED")
  }
  if pin ||
    size > b.ram_limit - b.bytes ||
    b.expires.contains(id) ||
    b.heap.length() >= 4096 {
    b.expire()
  }
  if b.heap.get(id) is Some(entry) {
    if pin {
      guard entry is Ram(_) else { fail("RAM_BUDGET_EXCEEDED") }
      b.pins[id] = size
    }
    b.dedup_hits += 1
    b.heap.remove(id)
    b.heap[id] = entry
    return id
  }
  guard b.heap.length() < 4096 else { fail("BUDGET_EXCEEDED") }
  let fits = size <= b.ram_limit - b.pins.values().fold(init=0, (n, v) => n + v)
  if pin && !fits {
    fail("RAM_BUDGET_EXCEEDED")
  }
  if b.persistent_cas() && size > b.disk_limit - b.disk_bytes - b.bytes {
    fail("DISK_BUDGET_EXCEEDED")
  }
  if fits {
    if size > b.ram_limit - b.bytes {
      for old in b.heap.keys().collect() {
        if size <= b.ram_limit - b.bytes {
          break
        }
        b.spill_entry(old)
      }
    }
    b.bytes += size
    b.heap[id] = Ram({
      data: parse_json(raw),
      label: { ..v.label, readers: v.label.readers.copy(), },
    })
    if pin {
      b.pins[id] = size
    }
  } else {
    b.spill_value(id, v)
  }
  if b.ttl > 0UL || b.backend != "" {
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
  if (b.ttl > 0UL || b.backend == "") &&
    b.expires.get(id) is Some(expiry) &&
    cmp(expiry, Json::number(@env.now().to_double())) <= 0 {
    b.expire()
    fail("INVALID_HANDLE")
  }
  let v = match b.heap.get(id) {
    Some(Ram(x)) => { data: parse_json(x.data.stringify()), label: x.label, }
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
  b.pins.clear()
  b.heap.clear()
  b.cache.clear()
  b.regs.clear()
  b.bytes = 0
  b.disk_bytes = 0
  b.closed = true
}

///|
async fn Broker::expire(b : Broker) -> Unit {
  if b.backend != "" && b.ttl == 0UL {
    return
  }
  let now = Json::number(@env.now().to_double())
  let mut compact = false
  for id in b.expires.keys().collect() {
    if cmp(b.expires[id], now) <= 0 {
      if b.persistent_cas() {
        let db = database(b.cas_path(), true)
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
      if b.heap.get(id) is Some(Disk(_, _, _)) {
        compact = true
      }
      b.pins.remove(id)
      b.heap.remove(id)
      b.expires.remove(id)
    }
  }
  if compact && b.spill is Some(old) {
    // Publish offsets only after every live record has been copied.
    let next = anonymous_spill()
    errdefer next.close()
    let records = []
    let mut used = 0
    for id, entry in b.heap {
      if entry is Disk(offset, size, label) {
        next.at(used.to_int64()).write(old.at(offset).read_exactly(size))
        records.push((id, Disk(used.to_int64(), size, label)))
        used += size
      }
    }
    for (id, entry) in records {
      b.heap[id] = entry
    }
    b.disk_bytes = used
    b.spill = Some(next)
    old.close()
  }
}

///|
pub fn Broker::cas_counters(b : Broker) -> (Int32, Int32) {
  (b.spill_events, b.dedup_hits)
}
