// Each persistent native session has its own key and register namespace.
// A process holds the file lock for the lifetime of the loaded session.

///|
async fn Broker::restore(b : Broker) -> Unit {
  let settings = field(field(b.policy, "$toml"), "gateway")
  let ttl = field(settings, "cas_ttl_sec")
  b.ttl = (if ttl is Null { 3600 } else { integer(ttl) }).to_uint64() * 1000UL
  if text(settings, "cas_mode") != "persistent" {
    return
  }
  let name = "session-" +
    hash(canonical(@json.to_json((b.caller, b.scope, b.revision))))
  let lock = @fs.open(
    b.home + "/" + name + ".lock",
    mode=ReadWrite,
    create_mode=OpenOrCreate,
    permission=0o600,
  )
  errdefer lock.close()
  guard lock.try_lock(Exclusive) else { fail("SESSION_BUSY") }
  let state = read_state(b.home, name)
  if obj(state).is_empty() {
    b.open_cas(name)
  }
  if !obj(state).is_empty() {
    let key = @hex.decode(str(field(state, "key")))
    guard key.length() == 32 else { fail("INVALID_STATE") }
    // Old JSON sessions use the original unsegmented local MAC.
    b.sid = ""
    b.key = Some(key)
    for id, entry in obj(field(state, "heap")) {
      let expiry = field(entry, "expiry")
      if cmp(expiry, Json::number(@env.now().to_double())) <= 0 {
        continue
      }
      let level = integer(field(entry, "level"))
      guard level >= 0 && level <= 2 else { fail("INVALID_STATE") }
      let label : Label = {
        provenance: text(entry, "provenance", fallback="root"),
        level,
        readers: arr(field(entry, "readers")).map(str),
      }
      let value = field(entry, "data")
      guard b.handle(cas_json(value), label) == id else {
        fail("INVALID_STATE")
      }
      ignore(b.save({ data: value, label, }))
      b.expires[id] = expiry
    }
    let regs = arr(field(state, "regs"))
    guard regs.length() <= 256 else { fail("INVALID_STATE") }
    for reg in regs {
      b.regs.push(str(reg))
    }
    if field(state, "bits") is Number(bits, ..) {
      b.bits = bits
    }
  }
  b.store_name = name
  b.lease = Some(lock)
}

///|
async fn Broker::checkpoint(b : Broker) -> Unit {
  if b.store_name == "" {
    return
  }
  if b.sid != "" {
    return b.write_cas()
  }
  let items = Map([])
  for id, expiry in b.expires {
    if cmp(expiry, Json::number(@env.now().to_double())) <= 0 {
      continue
    }
    let value = b.resolve(id)
    let entry : Json = {
      "provenance": js(value.label.provenance),
      "level": @json.to_json(value.label.level),
      "readers": @json.to_json(value.label.readers),
      "data": value.data,
      "expiry": expiry,
    }
    items[id] = entry
  }
  guard b.key is Some(key) else { fail("INVALID_STATE") }
  ignore(
    update(b.home, b.store_name, m => {
      m["key"] = js(@hex.encode(key))
      m["heap"] = Json::object(items)
      m["regs"] = @json.to_json(b.regs)
      m["bits"] = Json::number(b.bits)
      true
    }),
  )
}
