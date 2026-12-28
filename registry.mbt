// Keep read-modify-write operations under one lock across CLI processes.

///|
async fn update(
  home : String,
  table : String,
  change : (Map[String, Json]) -> Json raise,
) -> Json {
  @fs.mkdir(home, permission=0o700, recursive=true, allow_existing=true)
  let lock = @fs.open(
    home + "/state.lock",
    mode=ReadWrite,
    create_mode=OpenOrCreate,
    permission=0o600,
  )
  defer lock.close()
  lock.lock(Exclusive)
  let path = home + "/" + table + ".json"
  let state = obj(read_state(home, table))
  let value = change(state)
  let raw = Json::object(state).stringify()
  guard @utf8.encode(raw).length() <= 16777216 else { fail("STATE_TOO_LARGE") }
  let tmp = path + "." + random_id()
  @fs.write_text(tmp, raw, sync=Full, create_mode=CreateNew, permission=0o600)
  @fs.rename(tmp, path, replace=true)
  value
}

///|
async fn read_state(home : String, table : String) -> Json {
  let path = home + "/" + table + ".json"
  if @fs.exists(path) {
    guard @fs.kind(path, follow_symlink=false) == Regular &&
      @fs.file_size(path) <= 16777216L else {
      fail("INVALID_STATE")
    }
    parse_json(@fs.read_text(path))
  } else {
    Json::empty_object()
  }
}

///|
fn tool_alias(raw : String) -> String raise {
  let safe = raw.replace_all(old="-", new="_").replace_all(old=".", new="_")
  guard name_ok(safe) && safe.length() <= 128 else { fail("INVALID_TOOL") }
  safe
}

///|
async fn bind(home : String, ns : String, target : Json) -> Json {
  guard valid_namespace(ns) else { fail("INVALID_NAMESPACE") }
  ignore(read_policy(home))
  let tools = arr(
    field(upstream(target, "tools/list", Json::empty_object()), "tools"),
  )
  let seen : Map[String, Bool] = Map([])
  for t in tools {
    let k = tool_alias(str(field(t, "name")))
    guard !seen.contains(k) && field(t, "inputSchema") is Object(_) else {
      fail("INVALID_TOOL")
    }
    seen[k] = true
  }
  update(home, "bindings", m => {
    record_changes(m, ns, tools)
    m[ns] = { "target": target, "tools": Json::array(tools) }
    {
      "ok": true,
      "namespace": js(ns),
      "tool_count": @json.to_json(tools.length()),
    }
  })
}

///|
fn demo(caller : String) -> Broker raise {
  let b = Broker::new(caller~)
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
async fn load_broker(home : String, caller : String, examples : Bool) -> Broker {
  let bindings = obj(read_state(home, "bindings"))
  let policy = read_policy(home)
  let b = if examples && bindings.keys().all(k => k.has_prefix("$")) {
    demo(caller)
  } else {
    Broker::new(caller~)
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
            fail("UPSTREAM_ERROR")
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
      "description": "Discover tools by name and description",
      "inputSchema": {
        "type": "object",
        "properties": {
          "query": { "type": "string" },
          "since_rev": { "type": "integer" },
          "offset": { "type": "integer" },
          "limit": { "type": "integer" },
          "k": { "type": "integer" },
          "namespace": { "type": "string" },
          "detail": { "type": "string" },
        },
      },
    },
    {
      "name": "actp.run",
      "description": "Run an ACTP-IR plan",
      "inputSchema": {
        "type": "object",
        "required": ["plan"],
        "properties": {
          "plan": { "type": "string" },
          "session_handle": { "type": "string" },
          "approval_id": { "type": "string" },
        },
      },
    },
  ]
}

///|
pub fn Broker::find(
  b : Broker,
  query : String,
  detail~ : String = "compact",
  k~ : Int32 = 5,
  ns_filter~ : String = "",
) -> Json raise {
  guard k > 0 && k <= 100 && ["catalog", "compact", "full"].contains(detail) else {
    fail("INVALID_PARAMS")
  }
  let scores : Map[String, Int32] = Map([])
  let catalog : Map[String, Array[String]] = Map([])
  let words = query.to_lower().split(" ").map(x => x.to_owned()).collect()
  for name, t in b.tools {
    let ns = name.split(".").next().unwrap_or("").to_owned()
    if ns_filter != "" && ns_filter != ns {
      continue
    }
    catalog.get_or_init(ns, () => []).push(name)
    let mut score = 0
    for w in words {
      if name.to_lower().contains(w) {
        score += 3
      } else if t.summary.to_lower().contains(w) {
        score += 1
      }
    }
    if score > 0 {
      scores[name] = score
    }
  }
  if query == "*" || detail == "catalog" {
    let ns = Map([])
    let mut n = 0
    for key, a in catalog {
      n += a.length()
      let item : Json = {
        "c": @json.to_json(a.length()),
        "s": @json.to_json(a[:k.min(a.length())]),
      }
      ns[key] = item
    }
    return { "m": "cat", "n": @json.to_json(n), "ns": Json::object(ns) }
  }
  let names = scores.keys().collect()
  names.mut_view().stable_sort_by((x, y) => scores[y].compare(scores[x]))
  let items : Array[Json] = []
  for name in names[:k.min(names.length())] {
    let t = b.tools[name]
    let props = match field(t.schema, "properties") {
      Object(m) => m.keys().collect()
      _ => []
    }
    if detail == "full" {
      items.push({
        "name": js(name),
        "schema": t.schema,
        "risk": js(["READ_ONLY", "LOW_WRITE", "HIGH_SINK"][t.risk]),
        "untrusted_metadata": @json.to_json(t.output.level == 2),
      })
    } else {
      items.push(js(name + "(" + props.join(",") + ")"))
    }
  }
  {
    "m": js(if detail == "full" { "full" } else { "c" }),
    "t": Json::array(items),
  }
}
