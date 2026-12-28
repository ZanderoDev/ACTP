///|
fn revision(m : Map[String, Json]) -> Int32 raise {
  match m.get("$rev") {
    None => 0
    Some(v) => integer(v)
  }
}

// Namespace snapshots and their change log share one atomic replacement.

///|
fn record_changes(
  m : Map[String, Json],
  ns : String,
  tools : Array[Json],
) -> Unit raise {
  let rev = revision(m) + 1
  let log = obj(m.get("$changes").unwrap_or(Json::empty_object()))
  let current : Map[String, Bool] = Map([])
  for t in tools {
    let name = ns + "." + tool_alias(str(field(t, "name")))
    current[name] = true
    let old = log.get(name).unwrap_or(@json.null)
    let first = if field(old, "deleted") is False {
      field(old, "added_rev")
    } else {
      @json.to_json(rev)
    }
    log[name] = {
      "namespace": js(ns),
      "added_rev": first,
      "updated_rev": @json.to_json(rev),
      "deleted": false,
    }
  }
  for name, entry in log {
    if text(entry, "namespace") == ns &&
      !current.contains(name) &&
      field(entry, "deleted") is False {
      obj(entry)["deleted"] = true
      obj(entry)["updated_rev"] = @json.to_json(rev)
    }
  }
  m["$rev"] = @json.to_json(rev)
  m["$changes"] = Json::object(log)
}

///|
fn Broker::discover(b : Broker, args : Json) -> Json raise {
  let params = obj(args)
  guard (!params.contains("query") || field(args, "query") is String(_)) &&
    (
      !params.contains("namespace") ||
      field(args, "namespace") is Null ||
      (field(args, "namespace") is String(s) && !s.trim().is_empty())
    ) &&
    (
      !params.contains("detail") ||
      ["catalog", "compact", "full"].contains(text(args, "detail"))
    ) else {
    fail("INVALID_PARAMS")
  }
  let ns = text(args, "namespace")
  let m = obj(b.snapshot)
  let rev = revision(m)
  if field(args, "since_rev") is Null {
    let k = if field(args, "k") is Null {
      10
    } else {
      integer(field(args, "k"))
    }
    guard k > 0 && k <= 100 else { fail("INVALID_PARAMS") }
    let result = b.find(
      text(args, "query", fallback="*"),
      detail=text(args, "detail", fallback="compact"),
      k~,
      ns_filter=ns,
    )
    obj(result)["registry_rev"] = @json.to_json(rev)
    return result
  }
  let since = integer(field(args, "since_rev"))
  let limit = if field(args, "limit") is Null {
    50
  } else {
    integer(field(args, "limit"))
  }
  let offset = if field(args, "offset") is Null {
    0
  } else {
    integer(field(args, "offset"))
  }
  guard since >= 0 &&
    since <= 1000000000 &&
    limit >= 1 &&
    limit <= 200 &&
    offset >= 0 &&
    offset <= 10000000 else {
    fail("INVALID_PARAMS")
  }
  let added = []
  let updated = []
  let removed = []
  let mut n = 0
  let log = obj(m.get("$changes").unwrap_or(Json::empty_object()))
  let names = log.keys().collect()
  names.sort()
  for name in names {
    let entry = log[name]
    if integer(field(entry, "updated_rev")) <= since ||
      (ns != "" && text(entry, "namespace") != ns) {
      continue
    }
    if field(entry, "deleted") is False && !b.tools.contains(name) {
      continue
    }
    if !b.visible(name) {
      continue
    }
    n += 1
    if n <= offset || n > offset + limit {
      continue
    }
    if field(entry, "deleted") is True {
      removed.push(name)
      continue
    }
    let t = b.tools[name]
    b.tainted = true
    let item : Json = {
      "tool_name": js(name),
      "namespace": field(entry, "namespace"),
      "risk_level": js(["READ_ONLY", "LOW_WRITE", "HIGH_SINK"][t.risk]),
      "schema_fingerprint": js(hash(t.schema.stringify())),
      "untrusted_metadata": true,
      "updated_rev": field(entry, "updated_rev"),
    }
    if integer(field(entry, "added_rev")) > since {
      added.push(item)
    } else {
      updated.push(item)
    }
  }
  {
    "since_rev": @json.to_json(since),
    "current_rev": @json.to_json(rev),
    "added": Json::array(added),
    "updated": Json::array(updated),
    "removed": @json.to_json(removed),
    "has_more": @json.to_json(n > offset + limit),
  }
}

///|
fn Broker::visible(b : Broker, name : String) -> Bool raise {
  if field(b.policy, "$toml") is Object(_) {
    let (ns, tool) = policy_scopes(field(b.policy, "$toml"), name)
    for scope in [ns, tool] {
      if field(scope, "denied_principals") is Array(a) &&
        a.contains(js(b.caller)) {
        return false
      }
      if field(scope, "allowed_principals") is Array(a) &&
        !a.contains(js(b.caller)) {
        return false
      }
    }
    return true
  }
  let rule = field(b.policy, name)
  if rule is Null {
    return true
  }
  let m = obj(rule)
  for k in m.keys() {
    guard ["risk", "principals", "readers", "egress", "value_guards"].contains(
      k,
    ) else {
      fail("INVALID_POLICY")
    }
  }
  if m.get("principals") is Some(allowed) {
    return arr(allowed).contains(js(b.caller))
  }
  true
}
