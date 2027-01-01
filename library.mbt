///|
pub fn Label::combine(labels : Array[Label], op : String) -> Label {
  let mut result = trusted()
  let sources = [op]
  for lb in labels {
    result = result.join(lb)
    sources.push(lb.provenance)
  }
  let provenance = if labels.is_empty() {
    op
  } else {
    hash(sources.join("|"))[:16].to_owned()
  }
  { ..result, provenance, }
}

// Unlike schema comparison, CAS serialization preserves numeric types.

///|
fn cas_json(v : Json) -> String {
  match v {
    Object(m) => {
      let keys = m.keys().collect()
      keys.sort_by(lexical)
      "{" +
      keys.map(k => js(k).stringify() + ":" + cas_json(m[k])).join(",") +
      "}"
    }
    Array(a) => "[" + a.map(cas_json).join(",") + "]"
    _ => v.stringify()
  }
}

///|
fn Broker::cas_path(b : Broker) -> String {
  if b.backend != "" {
    b.backend
  } else {
    b.home + "/cas.db"
  }
}

///|
fn Broker::persistent_cas(b : Broker) -> Bool {
  b.sid != "" && (b.backend != "" || b.home != "")
}

// The caller owns the file and supplies the same secret and ID after restart.
// A library session must never inherit the gateway's authorization context.

///|
pub async fn Broker::attach_sqlite(
  b : Broker,
  storage_backend : String,
) -> Unit {
  guard !b.closed &&
    !b.busy &&
    b.home == "" &&
    b.backend == "" &&
    b.heap.is_empty() &&
    b.sid != "" &&
    storage_backend != "" &&
    storage_backend != ":memory:" else {
    fail("INVALID_PARAMS")
  }
  let db = database(storage_backend, true)
  defer db.close()
  if owned_mode(c_path(storage_backend)) != 0o100600 {
    @fs.chmod(storage_backend, 0o600)
  }
  db.init_cas()
  b.backend = storage_backend
  b.store_name = "library-" + hash(b.sid)
}

///|
pub async fn Broker::put(
  b : Broker,
  data : Json,
  label : Label,
  pin~ : Bool = false,
) -> String {
  guard !b.closed && !b.busy && label.level >= 0 && label.level <= 2 else {
    fail("INVALID_PARAMS")
  }
  validate_tree(data, 0)
  let id = b.save({ data: parse_json(data.stringify()), label, }, pin~)
  b.checkpoint()
  id
}

///|
pub async fn Broker::read(b : Broker, handle : String) -> Value {
  guard !b.closed else { fail("CLOSED") }
  let v = b.resolve(handle)
  {
    data: parse_json(v.data.stringify()),
    label: { ..v.label, readers: v.label.readers.copy(), },
  }
}

///|
fn Broker::fingerprint(b : Broker, id : String, v : Value) -> Json raise {
  let (kind, meta) = cas_info(v.data)
  let readers = v.label.readers.copy()
  readers.sort_by(lexical)
  let fp : Json = {
    "cap": js(id),
    "bytes": @json.to_json(@utf8.encode(cas_json(v.data)).length()),
    "type": js(kind),
    "readers": @json.to_json(readers),
    "meta": meta,
    "storage": js(
      if b.heap[id] is Disk(_, _, _) {
        "disk_spill"
      } else {
        "ram"
      },
    ),
    "integrity": js(["TRUSTED", "ENDORSED", "UNTRUSTED"][v.label.level]),
  }
  if v.label.level == 2 {
    for (k, name) in [("cols", "col_count"), ("keys", "key_count")] {
      if field(meta, k) is Array(items) {
        obj(meta).remove(k)
        obj(meta)[name] = @json.to_json(items.length())
      }
    }
    obj(fp)["content_withheld"] = true
    obj(fp)["hint"] = "Use q_extract(handle, schema={...}) for safe finite-domain extraction."
  }
  fp
}

// MoonBit String.compare uses length first. Python orders Unicode scalar values.

///|
fn lexical(a : String, b : String) -> Int32 {
  let right = b.iter()
  for x in a {
    guard right.next() is Some(y) else { return 1 }
    if x != y {
      return x.compare(y)
    }
  }
  if right.next() is Some(_) {
    -1
  } else {
    0
  }
}

///|
fn python_display(v : Json, nested~ : Bool = false) -> String {
  match v {
    String(s) if nested => {
      let quote = if s.contains("'") && !s.contains("\"") { "\"" } else { "'" }
      quote +
      s
      .replace_all(old="\\", new="\\\\")
      .replace_all(old=quote, new="\\" + quote)
      .replace_all(old="\n", new="\\n")
      .replace_all(old="\r", new="\\r")
      .replace_all(old="\t", new="\\t") +
      quote
    }
    Array(a) =>
      "[" + a.map(x => python_display(x, nested=true)).join(", ") + "]"
    Object(m) =>
      "{" +
      m
      .keys()
      .map(k => {
        python_display(js(k), nested=true) +
        ": " +
        python_display(m[k], nested=true)
      })
      .collect()
      .join(", ") +
      "}"
    _ => display(v)
  }
}
