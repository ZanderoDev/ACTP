///|
fn ascii_json(raw : String) -> String {
  let out = StringBuilder()
  for u in raw.code_units() {
    if u.to_int() >= 127 {
      out.write_string("\\u" + u.to_string(radix=16).pad_start(4, '0'))
    } else {
      out.write_char(u.to_int().to_byte().to_char())
    }
  }
  out.to_string()
}

///|
fn session_id(user : String, scope : String) -> String {
  if user.contains(":") || scope.contains(":") {
    let s = "[" + js(user).stringify() + ", " + js(scope).stringify() + "]"
    return "v2-" + @hex.encode(@utf8.encode(ascii_json(s)))
  }
  user + ":" + scope
}

///|
fn session_key(
  kid : String,
  master : Bytes,
  user : String,
  sid : String,
  policy : Json,
) -> Bytes {
  let rev = hash(ascii_json(canonical(field(policy, "$toml"))))[:16].to_owned()
  derive_bytes(kid, master, "local", user, sid, "cas-session-ifc-v1:" + rev, 32)
}

///|
fn signed_cap(
  secret : Bytes,
  sid : String,
  raw : String,
  label : Label,
  source : String,
) -> String {
  let readers = label.readers.copy()
  readers.sort_by(lexical)
  let tag = if readers.iter().all(r => r != "" && !r.contains_any(chars=",;")) {
    "i=" + label.level.to_string() + ";r=" + readers.join(",") + ";p=" + source
  } else {
    ascii_json(@json.to_json((label.level, readers, source)).stringify())
  }
  let cid = @hex.encode(
    @hmac.sum(Sha256, key=secret, @utf8.encode(raw + "||" + tag)),
  )[:32].to_owned()
  let mac = @hex.encode(
    @hmac.sum(Sha256, key=secret, @utf8.encode(sid + ":" + cid)),
  )[:32].to_owned()
  "cap://" + cid + "." + mac
}

///|
fn Db::init_cas(self : Db) -> Unit raise {
  self.exec(
    "CREATE TABLE IF NOT EXISTS cas_objects(session_id TEXT NOT NULL,cid TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(session_id,cid))",
  )
  self.exec(
    "CREATE TABLE IF NOT EXISTS cas_meta(handle TEXT PRIMARY KEY,session_id TEXT NOT NULL,cid TEXT NOT NULL,data_type TEXT NOT NULL,size_bytes INTEGER NOT NULL,integrity INTEGER NOT NULL,readers_json TEXT NOT NULL,provenance TEXT NOT NULL,source TEXT NOT NULL,created_at REAL NOT NULL,metadata_json TEXT NOT NULL)",
  )
  self.exec(
    "CREATE TABLE IF NOT EXISTS moon_sessions(name TEXT PRIMARY KEY,regs TEXT NOT NULL,bits REAL NOT NULL)",
  )
}

///|
async fn Broker::open_cas(b : Broker, name : String) -> Unit {
  let (kid, master) = master_key(b.home)
  b.sid = session_id(b.caller, b.scope)
  b.key = Some(session_key(kid, master, b.caller, b.sid, b.policy))
  let db = database(b.cas_path(), true)
  if owned_mode(c_path(b.cas_path())) != 0o100600 {
    @fs.chmod(b.cas_path(), 0o600)
  }
  defer db.close()
  db.exec("BEGIN IMMEDIATE")
  db.init_cas()
  b.prune_cas(db)
  for
    row in db.query(
      "SELECT json_array(regs,bits) FROM moon_sessions WHERE name=?",
      params=[name],
    ) {
    let a = arr(parse_json(row))
    let regs = arr(parse_json(str(a[0])))
    guard regs.length() <= 256 &&
      a[1] is Number(bits, ..) &&
      bits >= 0 &&
      bits.is_finite() else {
      fail("INVALID_STATE")
    }
    b.regs.append(regs.map(str))
    b.bits = bits
  }
  db.exec("COMMIT")
  b.store_name = name
}

///|
async fn Broker::read_cas(b : Broker, id : String) -> Value {
  guard b.persistent_cas() && b.key is Some(secret) else {
    fail("INVALID_HANDLE")
  }
  let db = database(b.cas_path(), false)
  defer db.close()
  let sql =
    #|SELECT json_array(CAST(payload AS TEXT),integrity,readers_json,provenance,created_at)
    #|FROM cas_meta JOIN cas_objects USING(session_id,cid)
    #|WHERE session_id=? AND handle=? AND size_bytes=length(payload)
  guard db.query(sql, params=[b.sid, id]) is [row] else {
    fail("INVALID_HANDLE")
  }
  let a = arr(parse_json(row))
  guard a[4] is Number(ts, ..) &&
    (b.ttl == 0UL || ts * 1000 + b.ttl.to_double() > @env.now().to_double()) else {
    fail("INVALID_HANDLE")
  }
  let raw = str(a[0])
  let label : Label = {
    provenance: str(a[3]),
    level: integer(a[1]),
    readers: arr(parse_json(str(a[2]))).map(str),
  }
  guard label.level >= 0 &&
    label.level <= 2 &&
    @hmac.equal(
      @utf8.encode(id),
      @utf8.encode(signed_cap(secret, b.sid, raw, label, str(a[3]))),
    ) else {
    fail("INVALID_HANDLE")
  }
  { data: parse_json(raw), label, }
}

///|
fn cas_info(data : Json) -> (String, Json) raise {
  match data {
    Array(a) if !a.is_empty() && a.iter().take(10).all(x => x is Object(_)) =>
      (
        "table",
        {
          "rows": @json.to_json(a.length()),
          "cols": @json.to_json(obj(a[0]).keys().take(20).collect()),
        },
      )
    Array(a) => ("list", { "length": @json.to_json(a.length()) })
    Object(m) =>
      ("object", { "keys": @json.to_json(m.keys().take(25).collect()) })
    String(s) =>
      (
        "text",
        {
          "chars": @json.to_json(s.to_array().length()),
          "lines": @json.to_json(s.split("\n").count()),
        },
      )
    _ =>
      (
        match data {
          True | False => "bool"
          Null => "NoneType"
          _ =>
            if data.stringify().contains_any(chars=".eE") {
              "float"
            } else {
              "int"
            }
        },
        Json::empty_object(),
      )
  }
}

///|
async fn Broker::write_cas(b : Broker) -> Unit {
  let db = database(b.cas_path(), true)
  if owned_mode(c_path(b.cas_path())) != 0o100600 {
    @fs.chmod(b.cas_path(), 0o600)
  }
  defer db.close()
  let rows = []
  for id, expiry in b.expires {
    guard expiry is Number(ts, ..) else { fail("INVALID_STATE") }
    let v = b.resolve(id)
    let raw = cas_json(v.data)
    let (kind, meta) = cas_info(v.data)
    rows.push((id, raw, kind, meta, v.label, (ts - b.ttl.to_double()) / 1000))
  }
  db.exec("BEGIN IMMEDIATE")
  b.prune_cas(db)
  for (id, raw, kind, meta, label, ts) in rows {
    let cid = id[6:38].to_owned()
    db.exec(
      "INSERT OR REPLACE INTO cas_objects(session_id,cid,payload) VALUES(?,?,CAST(? AS BLOB))",
      params=[b.sid, cid, raw],
    )
    db.exec(
      "INSERT INTO cas_meta(handle,session_id,cid,data_type,size_bytes,integrity,readers_json,provenance,source,created_at,metadata_json) VALUES(?,?,?,?,?,?,?,?,'moonbit',?,?) ON CONFLICT(handle) DO NOTHING",
      params=[
        id,
        b.sid,
        cid,
        kind,
        @utf8.encode(raw).length().to_string(),
        label.level.to_string(),
        @json.to_json(label.readers).stringify(),
        label.provenance,
        ts.to_string(),
        meta.stringify(),
      ],
    )
  }
  guard db.query(
      "SELECT coalesce(sum(size_bytes),0) FROM cas_meta WHERE session_id=?",
      params=[b.sid],
    )
    is [used] &&
    integer(parse_json(used)) <= b.disk_limit else {
    fail("DISK_BUDGET_EXCEEDED")
  }
  db.exec(
    "INSERT OR REPLACE INTO moon_sessions(name,regs,bits) VALUES(?,?,?)",
    params=[b.store_name, @json.to_json(b.regs).stringify(), b.bits.to_string()],
  )
  db.exec("COMMIT")
}

///|
fn Broker::prune_cas(b : Broker, db : Db) -> Unit raise {
  if b.ttl == 0UL {
    return
  }
  let cutoff = ((@env.now().to_double() - b.ttl.to_double()) / 1000).to_string()
  db.exec(
    "DELETE FROM cas_objects WHERE session_id=? AND cid IN (SELECT cid FROM cas_meta WHERE session_id=? AND created_at<=?)",
    params=[b.sid, b.sid, cutoff],
  )
  db.exec("DELETE FROM cas_meta WHERE session_id=? AND created_at<=?", params=[
    b.sid,
    cutoff,
  ])
}
