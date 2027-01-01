// Keep read-modify-write operations under one lock across CLI processes.

///|
async fn update(
  home : String,
  table : String,
  change : (Map[String, Json]) -> Json raise,
) -> Json {
  check_output(home)
  @fs.mkdir(home, permission=0o700, recursive=true, allow_existing=true)
  let name = home +
    (if table == "tokens" { "/tokens.lock" } else { "/state.lock" })
  let mode = owned_mode(c_path(name))
  guard mode == -1 || mode == 0o100600 else { fail("INVALID_LOCK") }
  let lock = @fs.open(
    name,
    mode=ReadWrite,
    create_mode=OpenOrCreate,
    permission=0o600,
  )
  defer lock.close()
  lock.lock(Exclusive)
  if table == "approvals" && use_queue(home) {
    return queue_update(home, change)
  }
  if table == "bindings" {
    if !@fs.exists(home + "/bindings.json") {
      return catalog_update(home, change)
    }
    guard owned_mode(c_path(home + "/registry.db")) == -1 else {
      fail("AMBIGUOUS_REGISTRY")
    }
  }
  let path = home + "/" + table + ".json"
  let state = obj(read_state(home, table))
  let value = change(state)
  let document : Json = if table == "tokens" {
    { "version": 1, "tokens": Json::object(state) }
  } else {
    Json::object(state)
  }
  let raw = document.stringify()
  guard @utf8.encode(raw).length() <= 16777216 else { fail("STATE_TOO_LARGE") }
  let tmp = path + "." + random_id()
  @fs.write_text(tmp, raw, sync=Full, create_mode=CreateNew, permission=0o600)
  @fs.rename(tmp, path, replace=true)
  value
}

///|
async fn read_state(home : String, table : String) -> Json {
  let path = home + "/" + table + ".json"
  if table == "approvals" && use_queue(home) {
    let db = database(home + "/registry.db", false)
    defer db.close()
    db.exec("BEGIN")
    let snapshot = Json::object(db.queue())
    db.exec("COMMIT")
    return snapshot
  }
  if table == "bindings" && owned_mode(c_path(home + "/registry.db")) != -1 {
    guard !@fs.exists(path) else { fail("AMBIGUOUS_REGISTRY") }
    let db = database(home + "/registry.db", false)
    defer db.close()
    db.exec("BEGIN")
    let snapshot = Json::object(db.catalog())
    db.exec("COMMIT")
    return snapshot
  }
  if owned_mode(c_path(path)) != -1 {
    if table == "cli_config" && @fs.file_size(path) > 4096 {
      fail("INVALID_STATE")
    }
    guard @fs.kind(path, follow_symlink=false) == Regular &&
      @fs.file_size(path) <= 16777216L else {
      fail("INVALID_STATE")
    }
    let doc = parse_json(@fs.read_text(path))
    if table == "tokens" {
      if field(doc, "tokens") is Object(_) &&
        owned_mode(c_path(path)) != 0o100600 {
        fail("INVALID_TOKEN_STORE")
      }
      token_records(doc)
    } else {
      doc
    }
  } else {
    Json::empty_object()
  }
}

///|
pub fn tool_alias(raw : String) -> String raise {
  guard raw.length() > 0 &&
    raw.length() <= 64 &&
    raw
    .to_array()
    .iter()
    .all(c => {
      c.is_ascii_alphabetic() ||
      c.is_ascii_digit() ||
      ['_', '-', '.'].contains(c)
    }) else {
    fail("INVALID_TOOL")
  }
  let reserved = raw.length() >= 26 &&
    raw[raw.length() - 26:].has_prefix("__mcp_") &&
    raw[raw.length() - 20:]
    .to_array()
    .iter()
    .all(c => c.is_ascii_digit() || (c >= 'a' && c <= 'f'))
  if name_ok(raw) &&
    !reserved &&
    ![
      "False", "None", "True", "and", "as", "assert", "async", "await", "break",
      "class", "continue", "def", "del", "elif", "else", "except", "finally", "for",
      "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not",
      "or", "pass", "raise", "return", "try", "while", "with", "yield",
    ].contains(raw) {
    return raw
  }
  let mut stem = raw.replace_all(old="-", new="_").replace_all(old=".", new="_")
  if stem.to_array()[0].is_ascii_digit() {
    stem = "_" + stem
  }
  if stem.has_prefix("__") || stem == "_" {
    stem = "t" + stem
  }
  stem[:stem.length().min(38)].to_owned() + "__mcp_" + hash(raw)[:20].to_owned()
}

///|
pub async fn bind(home : String, ns : String, target : Json) -> Json {
  guard valid_namespace(ns) else { fail("INVALID_NAMESPACE") }
  ignore(read_policy(home))
  let tools = arr(
    field(upstream(target, "tools/list", Json::empty_object()), "tools"),
  )
  let seen : Map[String, Bool] = Map([])
  for t in tools {
    guard !obj(t).contains("$legacy_risk") && !obj(t).contains("$legacy_ifc") else {
      fail("INVALID_TOOL")
    }
    if field(t, "inputSchema") is Null {
      obj(t)["inputSchema"] = normal_schema(t)
    }
    let k = tool_alias(str(field(t, "name")))
    guard !seen.contains(k) && field(t, "inputSchema") is Object(_) else {
      fail("INVALID_TOOL")
    }
    ignore(schema_nodes(field(t, "inputSchema")))
    seen[k] = true
  }
  update(home, "bindings", m => {
    let old = m.get(ns).unwrap_or(@json.null)
    let next : Json = { "target": target, "tools": Json::array(tools) }
    let previous = Map([])
    if field(old, "tools") is Array(items) {
      for t in items {
        previous[text(t, "name")] = t
      }
    }
    let mut added = 0
    let mut updated = 0
    for t in tools {
      let name = text(t, "name")
      if previous.get(name) is Some(prior) {
        if canonical(prior) != canonical(t) {
          updated += 1
        }
        previous.remove(name)
      } else {
        added += 1
      }
    }
    if field(old, "target") != target ||
      catalog_tools(old) != catalog_tools(next) {
      record_changes(m, ns, tools)
    }
    m[ns] = { "target": target, "tools": Json::array(tools) }
    {
      "ok": true,
      "namespace": js(ns),
      "tool_count": @json.to_json(tools.length()),
      "revision": @json.to_json(revision(m)),
      "diff": {
        "added": @json.to_json(added),
        "updated": @json.to_json(updated),
        "removed": @json.to_json(previous.length()),
      },
    }
  })
}

///|
fn demo(caller : String) -> Broker raise {
  let b = Broker::new(caller~, plan_timeout_sec=60.0, handler_timeout_sec=45.0)
  b.register(
    "logs.query",
    async fn(_) {
      @async.pause()
      [
        { "id": 1, "svc": "auth", "level": "INFO", "latency_ms": 12 },
        { "id": 2, "svc": "pay", "level": "ERROR", "latency_ms": 840 },
        { "id": 3, "svc": "pay", "level": "ERROR", "latency_ms": 620 },
        { "id": 4, "svc": "api", "level": "WARN", "latency_ms": 210 },
      ]
    },
    integrity=0,
    summary="Query sample production logs",
  )
  b.register(
    "tickets.create",
    async fn(args) {
      @async.pause()
      { "ticket_id": "TCK-1001", "summary": field(args, "summary") }
    },
    risk=1,
    integrity=0,
    schema={
      "type": "object",
      "properties": { "summary": { "type": "string" } },
      "required": ["summary"],
    },
  )
  b
}

///|
pub async fn load_broker(
  home : String,
  caller : String,
  examples : Bool,
) -> Broker {
  let bindings = obj(read_state(home, "bindings"))
  let policy = read_policy(home)
  let b = if examples && bindings.keys().all(k => k.has_prefix("$")) {
    demo(caller)
  } else {
    Broker::new(caller~, plan_timeout_sec=60.0, handler_timeout_sec=45.0)
  }
  b.home = home
  b.snapshot = Json::object(bindings)
  ignore(obj(policy))
  b.policy = policy
  b.revision = hash(Json::object(bindings).stringify() + policy.stringify())
  for ns, entry in bindings {
    if ns.has_prefix("$") {
      continue
    }
    let target = field(entry, "target")
    for t in arr(field(entry, "tools")) {
      let raw = str(field(t, "name"))
      let name = ns + "." + tool_alias(raw)
      if !b.visible(name) {
        continue
      }
      let rule = effective_rule(policy, name, t)
      let guards = match field(rule, "value_guards") {
        Null => []
        Array(a) => a
        _ => fail("INVALID_POLICY")
      }
      let risk = match text(rule, "risk", fallback="HIGH_SINK") {
        "READ_ONLY" => 0
        "LOW_WRITE" => 1
        "HIGH_SINK" => 2
        _ => fail("INVALID_POLICY")
      }
      let readers = match field(rule, "readers") {
        Null => ["*"]
        Array(a) => a.map(x => str(x))
        _ => fail("INVALID_POLICY")
      }
      b.register(
        name,
        async fn(args) {
          let result = invoke_bound(target, t, args)
          guard !(field(result, "isError") is True) else {
            fail("UPSTREAM_TOOL_ERROR")
          }
          if field(result, "structuredContent") is Null {
            field(result, "content")
          } else {
            field(result, "structuredContent")
          }
        },
        integrity=if text(
            field(field(policy, "$toml"), "defaults"),
            "default_integrity",
          ) ==
          "TRUSTED" {
          0
        } else {
          2
        },
        guards~,
        schema=field(t, "inputSchema"),
        summary=text(t, "description"),
        risk~,
        readers~,
        egress=text(rule, "egress", fallback=ns),
      )
    }
  }
  b
}

///|
fn definitions() -> Json {
  [
    {
      "name": "actp.find",
      "annotations": {
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
      },
      "description": "Discover tools or incremental registry changes since a revision. Supports query search (detail='compact'|'full'|'catalog') and delta sync via since_rev.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "query": {
            "type": "string",
            "description": "Search query or '*' for all tools",
          },
          "detail": { "type": "string", "enum": ["compact", "full", "catalog"] },
          "k": { "type": "integer", "minimum": 1, "maximum": 100 },
          "since_rev": { "type": ["integer", "null"], "minimum": 0 },
          "namespace": { "type": ["string", "null"] },
          "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
          "offset": { "type": "integer", "minimum": 0 },
        },
      },
    },
    {
      "name": "actp.run",
      "annotations": {
        "readOnlyHint": false,
        "destructiveHint": true,
        "idempotentHint": false,
        "openWorldHint": true,
      },
      "description": "Execute an ACTP-IR plan inside the broker with Dual-Lattice IFC, Capability CAS handles, and Approval Queue enforcement.",
      "inputSchema": {
        "type": "object",
        "properties": {
          "plan": { "type": "string", "description": "ACTP-IR program string" },
          "session_handle": {
            "type": "string",
            "description": "Optional principal-scoped session handle",
          },
          "approval_id": {
            "type": ["string", "null"],
            "description": "Optional approved apr_* ID for retry-match",
          },
        },
        "required": ["plan"],
      },
    },
  ]
}

///|
/// Resolve pre-migration spellings only when there is one catalog target.
/// Include hidden tools in collision checks so ACL filtering cannot redirect a call.
fn Broker::resolve_name(b : Broker, op : String) -> String raise {
  if b.tools.contains(op) {
    return op
  }
  guard op.split_once(".") is Some((ns, spelling)) &&
    field(field(b.snapshot, ns.to_owned()), "tools") is Array(tools) else {
    return op
  }
  let mut result = ""
  for t in tools {
    let raw = str(field(t, "name"))
    if raw.replace_all(old="-", new="_").replace_all(old=".", new="_") ==
      spelling.to_owned() {
      if result != "" {
        return op
      }
      result = ns.to_owned() + "." + tool_alias(raw)
    }
  }
  if result == "" {
    op
  } else {
    result
  }
}
