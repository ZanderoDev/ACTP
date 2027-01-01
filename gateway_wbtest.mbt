///|
async test "approval is bound to arguments, principal, session and revision" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let b = Broker::new()
  b.home = home
  let mut called = 0
  b.register(
    "task.write",
    async fn(args) {
      @async.pause()
      called += 1
      args
    },
    risk=2,
    integrity=0,
  )
  let plan = "return task.write(n=1)"
  let id = str(field(b.run(plan), "approval_id"))
  assert_eq(called, 0)
  ignore(decision(home, id, "APPROVED"))
  assert_true(
    field(b.run("return task.write(n=2)", approval=id), "ok") is False,
  )
  b.scope = "other"
  assert_true(field(b.run(plan, approval=id), "ok") is False)
  b.scope = ""
  b.revision = "new"
  assert_true(field(b.run(plan, approval=id), "ok") is False)
  b.revision = ""
  assert_true(field(b.run(plan, approval=id), "ok") is True)
  assert_eq(
    text(field(read_state(home, "approvals"), id), "status"),
    "EXECUTED",
  )
  assert_true(field(b.run(plan, approval=id), "ok") is False)
  assert_eq(called, 1)
}

///|
async test "unknown writes cannot silently retry" {
  let b = Broker::new()
  let mut called = 0
  b.register(
    "task.write",
    async fn(_) {
      @async.pause()
      called += 1
      fail("CONNECTION_CLOSED")
    },
    risk=1,
  )
  for _ in 0..<2 {
    assert_eq(
      text(b.run("return task.write()"), "code"),
      "EXECUTION_OUTCOME_UNKNOWN",
    )
  }
  assert_eq(called, 1)
}

///|
async test "token scopes and revocation" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let v = token_create(home, "tester", "cli", ["mcp:native"])
  let auth = "Bearer " + text(v, "bearer_token")
  assert_eq(authenticate(home, auth, "native"), "tester")
  assert_true(
    (Some(authenticate(home, auth, "compat")) catch { _ => None }) is None,
  )
  ignore(
    command(
      parse_options(["--home", home, "tokens", "revoke", text(v, "token_id")]),
    ),
  )
  assert_true(
    (Some(authenticate(home, auth, "native")) catch { _ => None }) is None,
  )
}

///|
async test "session isolation and notification handling" {
  let g : Gateway = {
    home: ".test-" + random_id(),
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  let a = g.session("a", "b:c")
  let b = g.session("a:b", "c")
  let id = str(field(a.run("return 'private'"), "cap"))
  assert_true(field(b.run("return cap('" + id + "')"), "ok") is False)
  assert_true(field(b.run("return cap('$0')"), "ok") is False)
  assert_true(
    g.rpc(
      request(0, "notifications/initialized", Json::empty_object()).stringify(),
      "a",
      "native",
    )
    is Null,
  )
  let info = g.rpc(
    request(1, "tools/list", Json::empty_object()).stringify(),
    "a",
    "native",
  )
  assert_eq(arr(field(rpc_value(info, 1), "tools")).length(), 2)
}

///|
async test "preflight rejects invalid plans before effects" {
  let b = Broker::new(strict_types=true, max_sites=1)
  let mut n = 0
  b.register("data.read", async fn(_) {
    @async.pause()
    n += 1
    []
  })
  for
    plan in [
      "x=data.read();n=x|count();return n|sort('id')", "return branch(True,data.read(),data.read())",
      "x=data.read();return unknown.tool()",
    ] {
    assert_eq(text(b.run(plan), "stage"), "preflight")
  }
  assert_eq(n, 0)
}

///|
async test "both planner paths enforce row budget" {
  for fuse in [true, false] {
    for limit in [4, 5] {
      let b = Broker::new(max_pipeline_rows=limit, fuse~)
      let v = b.run("return [1,2,3] | filter(x > 1) | count()")
      assert_eq(field(v, "ok") is True, limit == 5)
    }
  }
}

///|
async test "schema unions, guard and reader restrictions" {
  let b = Broker::new()
  b.register(
    "data.write",
    async fn(v) {
      @async.pause()
      v
    },
    risk=1,
    integrity=0,
    schema={
      "type": "object",
      "required": ["n"],
      "properties": {
        "n": { "anyOf": [{ "type": "integer" }, { "type": "null" }] },
      },
      "additionalProperties": false,
    },
    guards=[{ "arg": "n", "op": "<=", "value": 5 }],
  )
  assert_true(field(b.run("return data.write(n=4)"), "ok") is True)
  for
    plan in [
      "return data.write(n=True)", "return data.write(n=7)", "return data.write(n=4,x=0)",
    ] {
    assert_true(field(b.run(plan), "ok") is False)
  }
  b.register(
    "data.secret",
    async fn(_) {
      @async.pause()
      1
    },
    readers=["internal_ops"],
    integrity=0,
  )
  assert_eq(
    text(b.run("return data.write(n=data.secret())"), "code"),
    "IFC_CONFIDENTIALITY_BLOCK",
  )
}

///|
async test "finite domains and template safety" {
  let b = Broker::new()
  for
    plan in [
      "return q_extract('x',schema={'x':'string'})", "return q_extract('x',schema={'a':'int','b':'int','c':'int'})",
      "return template('{x.y}',x=2)",
    ] {
    assert_true(field(b.run(plan), "ok") is False)
  }
  assert_eq(text(b.run("return template('{{{x}}}',x='{y}')"), "val"), "{{y}}")
}

///|
async test "large numbers and stable ordering" {
  let b = Broker::new()
  let n = "1" + Array::make(349, "0").join("")
  let sorted = b.run("return [" + n + "1," + n + "0] | sort('id')")
  assert_eq(field(sorted, "val").stringify(), "[" + n + "0," + n + "1]")
}

///|
test "regex portable controls" {
  for p in ["\\a", "[\\a]", "[\\a-\\t]", "[\\b]", "[\\t-\\f]"] {
    for i in 0..<128 {
      let c = i.unsafe_to_char()
      let yes = match p {
        "[\\a-\\t]" => i >= 7 && i <= 9
        "[\\b]" => i == 8
        "[\\t-\\f]" => i >= 9 && i <= 12
        _ => i == 7
      }
      assert_eq(regex(p, c.to_string()), yes)
    }
  }
  assert_true(regex("\\babc\\b", "abc!"))
  assert_false(regex("\\babc\\b", "abcx"))
}

///|
async test "spill round trip and budget enforcement" {
  let b = Broker::new(ram_limit=0, disk_limit=20)
  let r = b.run("return 'value'")
  assert_eq(text(r, "val"), "value")
  assert_eq(text(b.run("return cap('$0')"), "val"), "value")
  assert_eq(text(b.run("return 'too large to fit'"), "code"), "BUDGET_EXCEEDED")
  b.close()
  assert_eq(text(b.run("return cap('$0')"), "code"), "CLOSED")
}

///|
async test "compensate successful writes in reverse order" {
  let b = Broker::new()
  let log = []
  b.register(
    "task.write",
    async fn(v) {
      @async.pause()
      v
    },
    risk=1,
    integrity=0,
    compensate=async fn(args, _) {
      @async.pause()
      log.push(integer(field(args, "id")))
    },
  )
  let result = b.run(
    "a=task.write(id=1);b=task.write(id=2);return get({},'missing')",
    rollback_on_error=true,
  )
  assert_eq(
    field(result, "rolled_back").stringify(),
    "[\"task.write\",\"task.write\"]",
  )
  assert_true(log == [2, 1])
}

///|
async test "streamable HTTP session and split SSE events" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let url = "http://" + server.local_addr().to_string() + "/mcp"
  @async.with_timeout(5000, async fn() {
    @async.with_task_group(async fn(group) {
      group.spawn_bg(async fn() {
        {
          let probe = server.accept()
          defer probe.close()
          ignore(probe.read_request())
          assert_eq(
            text(parse_json(probe.text.read_all()), "method"),
            "tools/list",
          )
          respond(probe, 400, { "error": "initialize first" })
        }
        for id in [1, 0, 2] {
          let conn = server.accept()
          defer conn.close()
          let req = conn.read_request()
          let body = parse_json(conn.text.read_all())
          let session = @http.CaseInsensitiveString("Mcp-Session-Id")
          if id != 1 {
            assert_true(req.headers.get(session) == Some("test-session"))
          }
          if id == 0 {
            respond(conn, 202, @json.null)
            continue
          }
          assert_true(field(body, "id") == @json.to_json(id))
          let headers : Map[@http.CaseInsensitiveString, String] = Map([])
          headers[session] = "test-session"
          headers[@http.CaseInsensitiveString("Content-Type")] = "text/event-stream"
          conn.send_response(200, "OK", extra_headers=headers)
          let result : Json = if id == 1 {
            { "protocolVersion": "2025-06-18" }
          } else {
            {
              "tools": [{ "name": "demo", "inputSchema": { "type": "object" } }],
            }
          }
          let msg : Json = {
            "jsonrpc": "2.0",
            "id": @json.to_json(id),
            "result": result,
          }
          conn.text.write_string(": heartbeat\r\n\r\nda")
          conn.flush_partial_data()
          conn.text.write_string("ta: " + msg.stringify() + "\r\n\r\n")
          conn.end_response()
        }
      })
      let result = remote(url, "tools/list", Json::empty_object())
      assert_eq(text(arr(field(result, "tools"))[0], "name"), "demo")
    })
  })
}

///|
async test "binding delta, scope filtering and removal" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let tools : Array[Json] = [
    { "name": "one", "inputSchema": { "type": "object" } },
    { "name": "two", "inputSchema": { "type": "object" } },
  ]
  ignore(
    update(home, "bindings", m => {
      record_changes(m, "test", tools)
      m["test"] = {
        "target": "https://example.invalid",
        "tools": Json::array(tools),
      }
      true
    }),
  )
  ignore(
    update(home, "policy", m => {
      m["test.two"] = { "principals": ["admin"] }
      true
    }),
  )
  let b = load_broker(home, "user", false)
  assert_eq(arr(field(b.discover({ "since_rev": 0 }), "added")).length(), 1)
  assert_eq(integer(field(b.discover({ "query": "*" }), "registry_rev")), 1)
  ignore(command(parse_options(["--home", home, "unbind", "test"])))
  let current = load_broker(home, "user", false)
  assert_true(
    arr(field(current.discover({ "since_rev": 1 }), "removed")) ==
    [js("test.one")],
  )
}

///|
async test "protocol negotiation" {
  let g : Gateway = {
    home: ".",
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  for version in ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"] {
    let info = g.dispatch(
      request(1, "initialize", { "protocolVersion": js(version) }),
      "user",
      "native",
    )
    assert_eq(text(info, "protocolVersion"), version)
  }
  let modern = g.dispatch(
    request(1, "server/discover", Json::empty_object()),
    "user",
    "compat",
  )
  assert_eq(text(modern, "mode"), "compat")
}

///|
async test "MCP schema bridge fixtures" {
  for suite in arr(parse_json(@fs.read_text("conformance/schemas.json"))) {
    let a = arr(suite)
    for data in arr(a[1]) {
      validate(a[0], data, 0)
    }
    for data in arr(a[2]) {
      let denied = try {
        validate(a[0], data, 0)
        false
      } catch {
        Fault("SCHEMA_VIOLATION") => true
        e => raise e
      }
      assert_true(denied)
    }
  }
}

///|
async test "vault strips sensitive values in keys and nested results" {
  let v = Vault::new()
  v.store("vault://demo", "private-value")
  let result = v.call(
    "vault://demo",
    async fn(secret, _) {
      @async.pause()
      { "message": [js("prefix " + secret)] }
    },
    Json::empty_object(),
  )
  assert_false(result.stringify().contains("private-value"))
  assert_true(result.stringify().contains("[REDACTED_VAULT_SECRET]"))
}

///|
async test "equivalent keyword orders share the same write" {
  let b = Broker::new()
  let mut n = 0
  b.register(
    "counter.write",
    async fn(_) {
      @async.pause()
      n += 1
      @json.to_json(n)
    },
    risk=1,
    integrity=0,
  )
  for plan in ["return counter.write(a=1,b=2)", "return counter.write(b=2,a=1)"] {
    assert_eq(integer(field(b.run(plan), "val")), 1)
  }
  assert_eq(n, 1)
}

///|
async test "bilingual CLI persists selection and honors overrides" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let saved = command(parse_options(["--home", home, "lang", "set", "id"]))
  assert_true(field(saved, "persisted") is True)
  assert_true(text(saved, "message").contains("Bahasa Indonesia"))
  let forced = command(parse_options(["--home=" + home, "--lang=en", "lang"]))
  assert_eq(text(forced, "source"), "cli_flag")
  assert_eq(text(forced, "language"), "en")
  assert_true(help("id").contains("CLI Gateway & eksekusi ACTP-IR"))
  for k, _ in messages("en") {
    assert_true(messages("id").contains(k))
  }
}
