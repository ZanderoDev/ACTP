///|
test "AutoGate matches read, write, sensitive, ambiguous and egress classifications" {
  for
    (name, risk) in [
      ("getUser", "READ_ONLY"),
      ("updateUserRole", "HIGH_SINK"),
      ("createTicket", "LOW_WRITE"),
      ("unknown", "HIGH_SINK"),
      ("getURL", "HIGH_SINK"),
    ] {
    assert_eq(infer_risk("notes." + name, {}).0, risk)
  }
  assert_true(
    infer_risk("notes.read", {
      "inputSchema": {
        "anyOf": [{ "properties": { "apiKey": { "type": "string" } } }],
      },
    }).1,
  )
  assert_eq(
    infer_risk("notes.search", { "annotations": { "openWorldHint": true } }).0,
    "HIGH_SINK",
  )
}

///|
async test "TOML defaults, overrides, guards, restricted namespace and hot reload" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  ignore(
    update(home, "bindings", m => {
      m["notes"] = {
        "target": ["fixture"],
        "tools": [
          { "name": "get", "inputSchema": { "type": "object" } },
          { "name": "save", "inputSchema": { "type": "object" } },
        ],
      }
      true
    }),
  )
  let source =
    #|[defaults]
    #|mcp_default_risk = "LOW_WRITE"
    #|use_autogate = false
    #|default_integrity = "UNTRUSTED"
    #|egress_principal = "internal_ops"
    #|[namespaces.notes]
    #|allowed_principals = ["user", "denied"]
    #|denied_principals = ["denied"]
    #|[tools."notes.get"]
    #|risk_level = "READ_ONLY"
    #|value_guards = [{arg="n", op="<", value=10}]
  let path = home + "/policies.toml"
  @fs.write_text(path, source)
  let gateway : Gateway = {
    home,
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  let b = gateway.session("user", "default")
  assert_eq(b.tools["notes.save"].risk, 1)
  assert_eq(b.tools["notes.get"].risk, 0)
  assert_eq(text(b.run("return notes.get(n=12)"), "code"), "VALUE_GUARD_FAILED")
  assert_true(gateway.session("denied", "default").tools.is_empty())
  assert_true(gateway.session("other", "default").tools.is_empty())
  @fs.write_text(path, "[defaults]\nuse_autogate = true")
  assert_eq(gateway.session("user", "default").tools["notes.save"].risk, 1)
  assert_true(b.closed)
  for
    bad in [
      "[defaults]\nuse_autogate=1", "[gateway]\nport=0", "[tools.test.get]\nrisk_level='READ_ONLY'",
      "[defaults]\nunknown=true",
    ] {
    @fs.write_text(path, bad)
    assert_true(
      (Some(gateway.session("user", "default")) catch { _ => None }) is None,
    )
  }
}

///|
async test "compat approvals deduplicate and cannot claim a native approval" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let b = Broker::new()
  b.home = home
  let args : Json = { "a-b": true }
  let id = b.claim("x.send", args, "", false)
  assert_eq(b.claim("x.send", args, "", false), id)
  ignore(decision(home, id, "APPROVED"))
  assert_true(
    (Some(b.claim("x.send", args, "", true)) catch { _ => None }) is None,
  )
  let compat = b.requested
  assert_true(id != compat)
  ignore(decision(home, compat, "APPROVED"))
  assert_eq(b.claim("x.send", args, "", true), compat)
  b.finish(compat, "EXECUTED")
  assert_eq(
    text(field(read_state(home, "approvals"), id), "status"),
    "APPROVED",
  )
}

///|
test "MCP content blocks and tool error metadata survive compat" {
  let result : Json = {
    "content": [{ "type": "image", "data": "AA==", "mimeType": "image/png" }],
    "structuredContent": { "n": 3 },
    "isError": true,
  }
  let out = compat_result(result)
  assert_eq(field(out, "content"), field(result, "content"))
  assert_eq(field(out, "structuredContent"), field(result, "structuredContent"))
  assert_eq(text(field(out, "_meta"), "actp/errorCode"), "UPSTREAM_TOOL_ERROR")
}

///|
async test "persistent sessions restore capabilities with principal and TTL isolation" {
  let home = ".test-" + random_id()
  @fs.mkdir(home)
  defer @fs.remove(home, recursive=true, allow_missing=true)
  @fs.write_text(
    home + "/policies.toml",
    "[gateway]\ncas_mode='persistent'\ncas_ttl_sec=3600",
  )
  let first : Gateway = {
    home,
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  let broker = first.session("user", "session")
  let cap = str(field(broker.run("return 'retained'"), "cap"))
  let second : Gateway = {
    home,
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  assert_true(
    (Some(second.session("user", "session")) catch { _ => None }) is None,
  )
  broker.close()
  let restored = second.session("user", "session")
  defer restored.close()
  assert_eq(text(restored.run("return cap('$0')"), "val"), "retained")
  let other = second.session("other", "session")
  defer other.close()
  assert_true(field(other.run("return cap('" + cap + "')"), "ok") is False)
  restored.expires[cap] = 0
  assert_true(field(restored.run("return cap('$0')"), "ok") is False)
}

///|
async test "recovery leaves active writes alone and quarantines abandoned claims" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let b = Broker::new()
  b.home = home
  let id = b.claim("notes.send", {}, "", false)
  ignore(decision(home, id, "APPROVED"))
  b.authorize("notes.send", {}, id)
  recover_approvals(home)
  assert_eq(
    text(field(read_state(home, "approvals"), id), "status"),
    "EXECUTING",
  )
  b.close()
  recover_approvals(home)
  assert_eq(text(field(read_state(home, "approvals"), id), "status"), "UNKNOWN")
  let next = Broker::new()
  next.home = home
  assert_true(
    (Some(next.claim("notes.send", {}, "", false)) catch { _ => None }) is None,
  )
}

///|
async test "client profiles, scope and failure rollback" {
  let home = ".test-" + random_id()
  @fs.mkdir(home)
  defer @fs.remove(home, recursive=true, allow_missing=true)
  for client in ["vscode", "claude", "codex", "hermes"] {
    let path = home + "/" + client
    let flags : Map[String, String] = { "--apply": "true", "--output": path }
    let report = install_client(home, client, "compat", flags)
    let raw = @fs.read_text(path)
    assert_true(raw.contains("/mcp/compat"))
    assert_true(raw.contains("Bearer actp_"))
    assert_true(!text(report, "config_preview").contains("Bearer actp_"))
    let token = field(read_state(home, "tokens"), text(report, "token_id"))
    assert_eq(field(token, "scopes").stringify(), "[\"mcp:compat\"]")
  }
  let before = read_state(home, "tokens")
  let flags : Map[String, String] = {
    "--apply": "true",
    "--output": home + "/hermes",
  }
  assert_true(
    (Some(install_client(home, "hermes", "native", flags)) catch { _ => None })
    is None,
  )
  assert_eq(read_state(home, "tokens"), before)
}

///|
test "hybrid discovery expands synonyms and exposes only structural schema metadata" {
  let b = Broker::new()
  b.register(
    "support.ticket",
    async fn(_) {
      @async.pause()
      true
    },
    schema={
      "type": "object",
      "properties": { "status": { "type": "string", "enum": ["hidden"] } },
    },
    egress="EXTERNAL_UNVERIFIED",
  )
  assert_eq(
    str(arr(field(b.find("bug"), "t"))[0]),
    "support.ticket(status?:enum)->obj !R [UNTRUSTED]",
  )
  let full = b.find("ticket", detail="full")
  assert_true(!full.stringify().contains("hidden"))
  assert_eq(text(full, "control_plane_taint"), "UNTRUSTED")
}

///|
async test "finite Q output and preflight before execution" {
  let mut called = 0
  let b = Broker::new(extractor=async fn(_, _) {
    @async.pause()
    called += 1
    { "n": 4096 }
  })
  let plan = "return q_extract('raw',schema={'n':'int'})"
  assert_eq(text(b.run(plan), "code"), "Q_EXTRACT_VIOLATION")
  assert_eq(called, 1)
  assert_eq(
    text(
      b.run(
        "a=q_extract('s',schema={'n':'int','m':'int'});return q_extract('s',schema={'n':'int','m':'int'})",
      ),
      "code",
    ),
    "Q_ENTROPY_BUDGET_EXCEEDED",
  )
  assert_eq(called, 1)
  assert_eq(bounded_number("-5 3.14 v10 +3 62"), 62)
  assert_true(!mentioned("notready", "ready"))
}

///|
test "Thompson NFA handles alternatives, lazy repeats, nullable loops and boundaries" {
  assert_true(regex("^(?:foo|bar){2,3}?$", "barfoo"))
  assert_false(regex("^(?:foo|bar){2,3}?$", "bar"))
  assert_true(regex("^(a?)*b$", "aaab"))
  assert_true(regex("\\A[\\dA-Z]{2}\\x21\\Z", "5A!"))
  assert_true(regex("\\Bcat\\B", "scattered"))
  assert_false(regex("(a|aa)+b", "aaaaaaaaaaaaaaaaaaaa"))
  for pattern in ["(a{64}){64}", "(?=a)", "(a)\\1", "[a", "a{4,2}"] {
    assert_true((Some(regex(pattern, "")) catch { _ => None }) is None)
  }
}

///|
async test "SkillForge preview, explicit apply and idempotent regeneration" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  ignore(
    update(home, "bindings", m => {
      m["notes"] = {
        "target": ["fixture"],
        "tools": [
          {
            "name": "get",
            "description": "hidden",
            "inputSchema": {
              "type": "object",
              "required": ["id"],
              "properties": { "id": { "type": "integer" } },
            },
          },
        ],
      }
      true
    }),
  )
  let b = load_broker(home, "user", false)
  for status in ["approval_required", "created", "unchanged"] {
    let result = generate_skills(
      b,
      home,
      "notes",
      status != "approval_required",
    )
    let row = arr(field(result, "skills"))[0]
    assert_eq(text(row, "status"), status)
    assert_false(text(row, "diff").contains("hidden"))
    assert_eq(@fs.exists(text(row, "path")), status != "approval_required")
  }
}

///|
async test "modern stateless HTTP pagination verifies pinned definition before call" {
  let tool : Json = { "name": "save", "inputSchema": { "type": "object" } }
  let mut calls = 0
  async fn send(_id : Int32, op : String, data : Json) -> Json {
    @async.pause()
    assert_eq(
      text(field(data, "_meta"), "io.modelcontextprotocol/protocolVersion"),
      "2026-07-28",
    )
    if op == "tools/list" {
      if text(data, "cursor") == "" {
        return { "tools": [], "nextCursor": "page2" }
      }
      return { "tools": [tool] }
    }
    assert_eq(op, "tools/call")
    calls += 1
    { "content": [] }
  }
  ignore(
    conversation(
      send,
      "tools/call",
      { "$pinned": tool, "arguments": {} },
      stateless=true,
    ),
  )
  let drift : Json = {
    "$pinned": { "name": "save", "inputSchema": { "type": "string" } },
    "arguments": {},
  }
  assert_true(
    (Some(conversation(send, "tools/call", drift, stateless=true)) catch {
      _ => None
    })
    is None,
  )
  assert_eq(calls, 1)
}

///|
test "registration validates nested constraints, dialects and reference targets" {
  let examples : Array[Json] = [
    { "properties": { "x": { "unevaluatedItems": true } } },
    { "$schema": "unknown" },
    { "$ref": "#/missing" },
    { "type": "string" },
    { "required": ["x", "x"] },
  ]
  for bad in examples {
    assert_true((Some(schema_nodes(bad)) catch { _ => None }) is None)
  }
  let schema : Json = {
    "properties": {
      "x": { "$ref": "#/properties/y/anyOf/0" },
      "y": { "anyOf": [{ "type": "integer" }] },
    },
  }
  validate(schema, { "x": 4 }, 0)
  assert_false(
    try {
      validate(schema, parse_json("{\"x\":4.0}"), 0)
      true
    } catch {
      _ => false
    },
  )
}

///|
async test "token store reads previous MoonBit and Python records and hides digests" {
  let home = ".test-" + random_id()
  @fs.mkdir(home)
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let old : Json = {
    "tok_old": {
      "principal": "qa",
      "harness": "app",
      "scopes": ["mcp:native"],
      "digest": js(hash("example")),
    },
  }
  @fs.write_text(home + "/tokens.json", old.stringify())
  assert_eq(authenticate(home, "bearer example", "native"), "qa")
  ignore(token_create(home, "other", "app", ["mcp:compat"]))
  let store = parse_json(@fs.read_text(home + "/tokens.json"))
  assert_eq(
    text(field(field(store, "tokens"), "tok_old"), "token_hash"),
    hash("example"),
  )
  let listing = command(parse_options(["--home", home, "tokens", "list"]))
  assert_false(listing.stringify().contains(hash("example")))
  ignore(
    command(parse_options(["--home", home, "tokens", "revoke", "tok_old"])),
  )
  assert_true(
    (Some(authenticate(home, "Bearer example", "native")) catch { _ => None })
    is None,
  )
}

///|
async test "doctor inspects without writing and initializes on request" {
  let home = ".test-" + random_id()
  assert_true(field(doctor(home, "qa", false), "ok") is False)
  assert_false(@fs.exists(home))
  defer @fs.remove(home, recursive=true, allow_missing=true)
  assert_true(field(doctor(home, "qa", true), "ok") is True)
  assert_true(@fs.exists(home + "/policies.toml"))
  assert_true(loopback_origin("http://[::1]:1400"))
  assert_false(loopback_origin("https://localhost.example.org"))
  assert_false(loopback_authority("localhost:65536"))
}
