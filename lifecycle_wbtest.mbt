///|
fn trusted_text(s : String) -> Value {
  { data: js(s), label: { level: 0, readers: ["*"], provenance: "src", }, }
}

///|
async test "pin refusal preserves spill and SQLite payloads" {
  for persistent in [false, true] {
    let home = ".test-" + random_id()
    defer @fs.remove(home, recursive=true, allow_missing=true)
    @fs.mkdir(home, permission=0o700)
    let b = Broker::new(ram_limit=10, disk_limit=16)
    defer b.close()
    b.ttl = 60000UL
    if persistent {
      b.home = home
      b.open_cas("s")
    }
    ignore(b.save(trusted_text("123456"), pin=true))
    let old = b.save(trusted_text("abcdef"))
    assert_true(
      (Some(b.save(trusted_text("other"), pin=true)) catch { _ => None })
      is None,
    )
    assert_eq(b.resolve(old).data, js("abcdef"))
    assert_true(
      (Some(b.save(trusted_text("abcdef"), pin=true)) catch { _ => None })
      is None,
    )
    if persistent {
      b.write_cas()
      assert_eq(b.read_cas(old).data, js("abcdef"))
    }
  }
}

///|
async test "expired spill cannot displace a live record" {
  let b = Broker::new(ram_limit=10, disk_limit=5)
  defer b.close()
  let old = b.save(trusted_text("old"))
  let live = b.save(trusted_text("new"))
  b.spill_entry(live)
  b.expires[old] = 0
  b.spill_entry(old)
  assert_eq(b.resolve(live).data, js("new"))
  let second = b.save(trusted_text("two"))
  b.expires[live] = 0
  b.expires[second] = 0
  b.spill_entry(second)
  assert_eq((b.bytes, b.disk_bytes, b.heap.length()), (0, 0, 0))
}

///|
async test "spill compaction and expired SQLite pins" {
  let b = Broker::new(ram_limit=0, disk_limit=10)
  defer b.close()
  let old = b.save(trusted_text("old"))
  let live = b.save(trusted_text("new"))
  b.expires[old] = 0
  assert_true((Some(b.resolve(old)) catch { _ => None }) is None)
  assert_eq(b.disk_bytes, 5)
  ignore(b.save(trusted_text("two")))
  assert_eq(b.resolve(live).data, js("new"))
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  @fs.mkdir(home, permission=0o700)
  let h = Broker::new(ram_limit=4)
  defer h.close()
  h.ttl = 60000UL
  h.home = home
  h.open_cas("s")
  let a = h.save(trusted_text("aa"), pin=true)
  h.write_cas()
  h.expires[a] = 0
  let c = h.save(trusted_text("bb"), pin=true)
  assert_eq(h.heap.length(), 1)
  h.write_cas()
  assert_eq(h.read_cas(c).data, js("bb"))
  let db = database(home + "/cas.db", false)
  defer db.close()
  assert_eq(db.query("SELECT handle FROM cas_meta"), [c])
}

///|
test "schema preserves huge integers but rejects float overflow" {
  let huge = parse_json("1" + "0".repeat(400))
  validate(
    { "properties": { "x": { "type": "number", "minimum": huge } } },
    { "x": huge },
    0,
  )
  for s in ["NaN", "Infinity", "1e309"] {
    assert_true(
      (Some(validate_tree(parse_json(s), 0)) catch { _ => None }) is None,
    )
  }
}

///|
async test "unambiguous reader labels and persistent disk accounting" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  @fs.mkdir(home, permission=0o700)
  let b = Broker::new(caller="a,b", ram_limit=16, disk_limit=24)
  defer b.close()
  b.home = home
  b.ttl = 60000UL
  b.open_cas("s")
  let a : Label = { level: 0, readers: ["a,b"], provenance: "demo", }
  let c : Label = { level: 0, readers: ["a", "b"], provenance: "demo", }
  assert_true(b.handle("1", a) != b.handle("1", c))
  assert_true(
    (Some(b.save({ data: js("a".repeat(18)), label: a, }, pin=true)) catch {
      _ => None
    })
    is None,
  )
  let id = b.save({ data: "abc", label: a, })
  b.write_cas()
  let db = database(home + "/cas.db", false)
  defer db.close()
  assert_eq(db.query("SELECT size_bytes FROM cas_meta"), ["5"])
  b.expires[id] = 0
  assert_true((Some(b.resolve(id)) catch { _ => None }) is None)
  assert_true(db.query("SELECT cid FROM cas_objects").is_empty())
  assert_true(db.query("SELECT handle FROM cas_meta").is_empty())
}

///|
async test "session capabilities are signed and isolated from caller mutations" {
  let b = Broker::new(caller="owner")
  defer b.close()
  assert_true(b.sid.has_prefix("sess_") && b.sid.length() == 17)
  let value : Json = { "entry": [1, 2] }
  let readers = ["owner"]
  let id = b.put(value, { readers, level: 0, provenance: "source", })
  assert_eq(id.length(), 71)
  assert_eq(id[38], '.')
  readers[0] = "other"
  obj(value)["entry"] = false
  let snapshot = b.read(id)
  assert_eq(snapshot.data, { "entry": [1, 2] })
  obj(snapshot.data)["entry"] = false
  snapshot.label.readers[0] = "other"
  assert_eq(b.read(id).data, { "entry": [1, 2] })
  let other = Broker::new(caller="owner")
  defer other.close()
  let forged = other.run("return cap('" + id + "')")
  assert_eq(text(forged, "code"), "CAP_FORGERY_DETECTED")
}
