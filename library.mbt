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
  b.sid != "" && (b.backend != "" || (b.home != "" && b.store_name != ""))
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

///|
pub fn Broker::metrics(b : Broker) -> Json {
  {
    "plans_compiled": @json.to_json(b.plans),
    "preflight_rejects": @json.to_json(b.rejects),
    "q_extract_calls": @json.to_json(b.q_calls),
    "q_extract_input_tokens": @json.to_json(b.q_in),
    "q_extract_output_tokens": @json.to_json(b.q_out),
    "q_extract_entropy_bits_used": Json::number(
      b.bits,
      repr=decimal_seconds(b.bits),
    ),
  }
}

///|
pub fn Broker::discard_approval(b : Broker, id : String) -> Unit {
  b.approvals.remove(id)
}

///|
pub fn Broker::allocate_register(b : Broker, handle : String) -> String raise {
  guard b.heap.contains(handle) else { fail("CAP_FORGERY_DETECTED") }
  for i, h in b.regs {
    if h == handle {
      return "$" + i.to_string()
    }
  }
  guard b.regs.length() < b.max_registers && b.regs.length() < 256 else {
    fail("REGISTER_LIMIT_EXCEEDED")
  }
  let id = "$" + b.regs.length().to_string()
  b.regs.push(handle)
  id
}

///|
pub fn Broker::resolve_handle(b : Broker, ref_ : String) -> String raise {
  if ref_.has_prefix("$") {
    guard ref_.length() <= 4 && ref_.length() > 1 else {
      fail("CAP_FORGERY_DETECTED")
    }
    let i = integer(parse_json(ref_[1:].to_owned())) catch {
      _ => fail("CAP_FORGERY_DETECTED")
    }
    guard i >= 0 && i < b.regs.length() && ref_ == "$" + i.to_string() else {
      fail("CAP_FORGERY_DETECTED")
    }
    return b.regs[i]
  }
  guard b.heap.contains(ref_) else { fail("CAP_FORGERY_DETECTED") }
  ref_
}

///|
pub fn Gateway::new(home : String) -> Gateway {
  { home, sessions: Map([]), loaded: None, config_seen: false, }
}

///|
pub async fn Gateway::serve_http(
  g : Gateway,
  host~ : String = "127.0.0.1",
  port~ : Int32 = 1400,
  strict_protocol~ : Bool = false,
) -> Unit {
  let addr = match host {
    "localhost" | "127.0.0.1" => "127.0.0.1"
    "[::1]" | "::1" => "[::1]"
    _ => fail("LOOPBACK_REQUIRED")
  }
  guard port >= 0 && port <= 65535 else { fail("INVALID_PARAMS") }
  g.refresh_policy()
  g.serve(addr, port.to_string(), strict_protocol~)
}

///|
pub fn Gateway::close(g : Gateway) -> Unit {
  for _, b in g.sessions {
    b.close()
  }
  g.sessions.clear()
}

///|
pub fn validate_object_against_schema(
  schema : Json,
  value : Json,
) -> Unit raise {
  guard value is Object(_) else { fail("SCHEMA_VIOLATION") }
  ignore(schema_nodes(schema))
  validate_tree(value, 0)
  validate(schema, value, 0)
}

///|
pub fn validate_safe_regex(pattern : String) -> Unit raise {
  ignore(regex(pattern, ""))
}

///|
pub fn autogate_infer_policy(
  tool : Json,
  trusted_namespaces~ : Array[String] = [],
  default_readers~ : Array[String] = ["*"],
) -> Json raise {
  let name = str(field(tool, "name"))
  let ns = if name.split_once(".") is Some((s, _)) { s.to_owned() } else { "" }
  let (risk, secret) = infer_risk(name, tool)
  let trusted_source = risk == "READ_ONLY" && trusted_namespaces.contains(ns)
  let readers = if secret {
    if default_readers.contains("*") ||
      default_readers.contains("internal_restricted") {
      ["internal_restricted"]
    } else {
      []
    }
  } else {
    default_readers.copy()
  }
  readers.sort_by(lexical)
  {
    "name": js(name),
    "egress_principal": js(
      if trusted_source {
        "internal_ops"
      } else {
        "EXTERNAL_UNVERIFIED"
      },
    ),
    "risk_level": js(risk),
    "output_integrity": js(if trusted_source { "TRUSTED" } else { "UNTRUSTED" }),
    "output_readers": @json.to_json(readers),
  }
}

///|
pub fn normalize_input_schema(schema : Json) -> Json raise {
  guard schema is Object(_) else { fail("SCHEMA_VIOLATION") }
  let copy = parse_json(schema.stringify())
  if !obj(copy).contains("properties") {
    obj(copy)["properties"] = Json::empty_object()
  }
  ignore(schema_nodes(copy)) catch {
    _ => fail("SCHEMA_VIOLATION")
  }
  copy
}

///|
pub fn validate_q_extract_output(output : Json, schema : Json) -> Json raise {
  checked_output(output, schema)
}

///|
pub fn default_q_llm_extractor(raw : Json, schema : Json) -> Json raise {
  default_extract(raw, schema)
}

///|
pub fn Broker::control_plane_taint(b : Broker) -> Int32 {
  if b.tainted {
    2
  } else {
    0
  }
}
