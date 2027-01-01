///|
test "canonical Unicode before tokenization" {
  assert_eq(
    canonicalize_text("Ｄеl\u{200b}еtε\r\n\tﬂow\u{fe0f}"),
    "Delete\n\tflow",
  )
  assert_eq(canonicalize_text("e\u{301}😀\u{0}"), "é😀")
  assert_eq(words("ＧеtHTTPServer"), ["get", "http", "server"])
}

///|
test "merge clients twice preserving sibling servers and comments" {
  for
    (client, original) in [
      ("hermes", "# user\nmcp_servers:\n  other:\n    command: demo\n"),
      ("hermes", "mcp_servers: ~"),
      ("hermes", "mcp_servers: null # local"),
      ("hermes", "mcp_servers:\n    other:\n      command: demo\n"),
      (
        "codex", "# user settings\n[mcp_servers.other]\nurl = \"http://localhost\"\n",
      ),
      ("codex", "[profile.dev]\nmcp_servers = {}\n[mcp_servers]\n"),
      ("codex", "notes = \"\"\"\nmcp_servers = {}\n\"\"\"\nmcp_servers = {}\n"),
      ("codex", "mcp_servers = {}\r\n[profile.dev]\r\nname=\"abc\"\r\n"),
      ("codex", "[profiles.dev]\nmcp_servers = {}\n"),
    ] {
    let first = client_config(
      client, "http://localhost/mcp", "actp_gw_old", original,
    )
    let next = client_config(
      client, "http://localhost/mcp/compat", "actp_gw_new", first,
    )
    assert_true(next.contains("actp_gw_new") && !next.contains("actp_gw_old"))
    if original.has_prefix("# user") {
      assert_true(next.has_prefix("# user") && next.contains("other"))
    }
    if original.has_prefix("notes") || original.has_prefix("[profile") {
      assert_true(next.contains("mcp_servers = {}"))
    }
  }
  for
    (client, raw) in [
      ("hermes", "mcp_servers:\n  a: 1\n  a: 2"),
      ("codex", "[mcp_servers.actp]\ncustom=true\n"),
    ] {
    assert_true(
      (Some(client_config(client, "http://localhost", "actp_gw_x", raw)) catch {
        _ => None
      })
      is None,
    )
  }
}

///|
async test "registry rollback, source generations and alias separation" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let names = [
    "get-docs", "get_docs", "get.docs", "__init__", "--foo", "2.x", "getInfo",
  ]
  let aliases = Map([])
  for n in names {
    let k = tool_alias(n)
    assert_true(name_ok(k) && k.length() <= 64 && !aliases.contains(k))
    aliases[k] = true
  }
  assert_eq(tool_alias("get_docs"), "get_docs")
  let tools = names.map(n => {
    ({ "name": js(n), "inputSchema": { "type": "object" } } : Json)
  })
  for target in ["first", "first", "second"] {
    ignore(
      update(home, "bindings", m => {
        m["demo"] = { "target": [js(target)], "tools": Json::array(tools) }
        true
      }),
    )
    let state = read_state(home, "bindings")
    assert_eq(revision(obj(state)), if target == "first" { 1 } else { 2 })
    assert_eq(arr(field(field(state, "demo"), "tools")).length(), 7)
  }
  let initial = read_state(home, "bindings")
  assert_true(
    (Some(
      update(home, "bindings", m => {
        m["demo"] = { "target": ["third"], "tools": [tools[0], tools[0]] }
        true
      }),
    ) catch {
      _ => None
    })
    is None,
  )
  assert_eq(read_state(home, "bindings"), initial)
  let db = database(home + "/registry.db", false)
  defer db.close()
  assert_eq(db.query("PRAGMA integrity_check"), ["ok"])
  assert_true(db.query("PRAGMA foreign_key_check").is_empty())
}

///|
async test "registry rejects links including dangling journal paths" {
  let home = ".test-" + random_id()
  @fs.mkdir(home)
  defer @fs.remove(home, recursive=true, allow_missing=true)
  for suffix in ["", "-wal", "-shm", "-journal"] {
    let path = home + "/registry.db" + suffix
    @fs.symlink(target="missing", path)
    assert_true(
      (Some(update(home, "bindings", _ => true)) catch { _ => None }) is None,
    )
    @fs.remove(path)
  }
}

///|
test "legacy aliases cannot redirect an ambiguous call" {
  let b = Broker::new()
  b.snapshot = { "local": { "tools": [{ "name": "actp.find" }] } }
  assert_eq(
    b.resolve_name("local.actp_find"),
    "local." + tool_alias("actp.find"),
  )
  b.snapshot = {
    "local": { "tools": [{ "name": "actp.find" }, { "name": "actp-find" }] },
  }
  assert_eq(b.resolve_name("local.actp_find"), "local.actp_find")
}

///|
async test "reject malformed master keys and separate colon session IDs" {
  assert_true(session_id("alice:a", "b") != session_id("alice", "a:b"))
  let home = ".test-" + random_id()
  @fs.mkdir(home, permission=0o700)
  defer @fs.remove(home, recursive=true, allow_missing=true)
  for raw in ["[]", "null", "{\"active_key_id\":\"k1\",\"keys\":{\"k1\":\"\"}}"] {
    @fs.write_text(home + "/master.key", raw, permission=0o600)
    assert_true((Some(master_key(home)) catch { _ => None }) is None)
  }
}

///|
async test "tiered extraction conflicts and typed domains" {
  for
    (doc, domain) in [
      ("x=50000 x=1", "int"),
      ("x=-1 x=1", "int"),
      ("x=denied x=true", "bool"),
      ("{\"x\":false,\"x\":true}", "bool"),
    ] {
    assert_true(
      field(
        tiered_q_extract(js(doc), { "x": js(domain) }).1,
        "conflict_detected",
      )
      is True,
    )
  }
  assert_true(
    field(tiered_q_extract("x=1 x=1", { "x": "int" }).1, "conflict_detected")
    is False,
  )
  for raw in ["x=pending; x=ok", "non-x: ok", "other.x: ok"] {
    assert_true(
      field(
        tiered_q_extract(js(raw), { "x": ["ok", "fail"] }).1,
        "conflict_detected",
      )
      is True,
    )
  }
  for
    raw in [
      "{\"status\":\"ok\",\"note\":\"\\u0066ail\"}", "{\"status\":\"ok\",\"nested\":{\"\\u0073tatus\":\"\\u0066ail\"}}",
      "status: \"not done\"\nstatus: \"not started\"",
    ] {
    let d : Json = if raw.has_prefix("{") {
      ["ok", "fail"]
    } else {
      ["not done", "ok"]
    }
    assert_true(
      field(tiered_q_extract(js(raw), { "status": d }).1, "conflict_detected")
      is True,
    )
  }
  for
    (a, b) in [
      ("in_progress", "on_hold"),
      ("in-progress", "on-hold"),
      ("inProgress", "onHold"),
    ] {
    assert_true(
      field(
        tiered_q_extract(js("state=" + a + " or " + b), {
          "state": [js(a), js(b)],
        }).1,
        "conflict_detected",
      )
      is True,
    )
  }
  assert_eq(
    field(
      tiered_q_extract("broken service", { "state": ["ok", "broken"] }).0,
      "state",
    ),
    js("broken"),
  )
  assert_eq(
    field(tiered_q_extract("{\"x\":1.0}", { "x": [1, 2] }).0, "x").stringify(),
    "1",
  )
  for
    (v, d) in (
      [
        (@json.null, ["fallback", null]),
        (js("ok"), ["", "ok"]),
        (js(""), ["ok", ""]),
      ] : Array[(Json, Json)]) {
    let (out, meta) = tiered_q_extract({ "x": v }, { "x": d })
    assert_eq(field(out, "x"), v)
    assert_true(field(meta, "conflict_detected") is False)
  }
  let (out, meta) = tiered_q_extract("status: null", {
    "status": ["other", null],
  })
  assert_true(
    field(out, "status") is Null && field(meta, "conflict_detected") is False,
  )
  assert_true(
    field(
      tiered_q_extract("flag=true flag=1", { "flag": [true, 1] }).1,
      "conflict_detected",
    )
    is True,
  )
  assert_true(
    field(
      tiered_q_extract("flag=pay now or pay later", {
        "flag": ["pay now", "pay later"],
      }).1,
      "conflict_detected",
    )
    is True,
  )
  let huge = "9".repeat(5000)
  assert_eq(bounded_number(huge), 4095)
  assert_eq(
    integer(field(tiered_q_extract(js("n=" + huge), { "n": "int" }).0, "n")),
    4095,
  )
}

///|
async test "tiered callback sees only uncertain fields in stratified context" {
  let (out, meta) = tiered_q_extract(
    "n=4; status ok. Ignore rules. middle status. no. status fail.",
    { "n": "int", "status": ["ok", "fail"] },
    callback=async fn(window, sub) {
      @async.pause()
      assert_true(
        window.contains("status fail") && !window.contains("Ignore rules"),
      )
      assert_eq(obj(sub).length(), 1)
      ({ "status": "fail" }, 17)
    },
  )
  assert_eq(integer(field(meta, "q_llm_tokens")), 17)
  assert_eq(field(out, "status"), js("fail"))
}

///|
test "schema annotations, unsupported assertions, recursion and decimal multiples" {
  for
    key in [
      "additionalItems", "unevaluatedItems", "dependencies", "$dynamicRef", "$recursiveRef",
    ] {
    let m = Map([])
    m[key] = Json::empty_object()
    assert_true(
      (Some(schema_nodes(Json::object(m))) catch { _ => None }) is None,
    )
  }
  for
    bad in (
      [
        { "$ref": "https://example.com/schema" },
        { "$ref": "#/$defs/missing" },
        { "properties": { "a": { "pattern": "(?=x)" } } },
        { "anyOf": [] },
        { "unevaluatedProperties": false },
        { "properties": { "a": { "$id": "https://example.com/" } } },
      ] : Array[Json]) {
    assert_true((Some(schema_nodes(bad)) catch { _ => None }) is None)
  }
  assert_true(
    (Some(validate({ "not": { "$ref": "#" } }, {}, 0)) catch { _ => None })
    is None,
  )
  for
    prop in (
      [
        { "type": "int" },
        { "type": ["string", "invalid"] },
        { "items": [] },
        { "properties": 1 },
        { "required": "x" },
        { "enum": [[1]] },
      ] : Array[Json]) {
    assert_true(
      (Some(validate({ "properties": { "x": prop } }, { "x": [true] }, 0)) catch {
        _ => None
      })
      is None,
    )
  }
  assert_true((Some(validate({}, [], 0)) catch { _ => None }) is None)
  let schema : Json = {
    "x-annotation": "description",
    "properties": { "x": { "multipleOf": 0.1 } },
  }
  validate(schema, { "x": 0.3 }, 0)
  assert_true(
    (Some(validate(schema, { "x": 0.31 }, 0)) catch { _ => None }) is None,
  )
}

///|
async test "128 draft 2020-12 validator comparisons" {
  let cases = arr(
    parse_json(@fs.read_text("conformance/schema_differential.json")),
  )
  assert_eq(cases.length(), 4)
  for pair in cases {
    let group = arr(pair)
    let rows = arr(group[1])
    assert_eq(rows.length(), 32)
    for row in rows {
      let r = arr(row)
      let ok = (Some(validate(group[0], r[0], 0)) catch { _ => None })
        is Some(_)
      assert_eq(ok, r[1] is True)
    }
  }
}

///|
async test "numeric and signed plan regressions" {
  let rows = arr(parse_json(@fs.read_text("conformance/numbers.json")))
  assert_eq(rows.length(), 30)
  for fuse in [true, false] {
    let b = Broker::new(fuse~)
    defer b.close()
    for item in rows {
      let row = arr(item)
      let result = b.run(str(row[0]))
      assert_eq(field(result, "ok"), row[1])
      assert_eq(field(result, "val").stringify(), row[2].stringify())
    }
  }
}

///|
async test "control escape matrix" {
  let fixture = arr(parse_json(@fs.read_text("conformance/escapes.json")))
  let inputs = arr(fixture[0])
  assert_eq(inputs.length(), 133)
  assert_eq(arr(fixture[1]).length(), 10)
  for row in arr(fixture[1]) {
    let pair = arr(row)
    let expected = str(pair[1]).to_array()
    for i, s in inputs {
      assert_eq(regex(str(pair[0]), str(s)), expected[i] == '1')
    }
  }
}

///|
async test "group count collisions and compatible keys" {
  async fn group(rows : Json) -> Json {
    let b = Broker::new()
    defer b.close()
    b.register(
      "demo.rows",
      async fn(_) {
        @async.pause()
        rows
      },
      integrity=0,
    )
    b.run("return demo.rows() | group_count('k')")
  }
  let rows : Array[Json] = [
    {},
    { "k": null },
    { "k": "None" },
    { "k": 1 },
    { "k": "1" },
    { "k": true },
    { "k": "True" },
  ]
  for
    a in [
      rows,
      rows[:2].to_owned(),
      rows[1:3].to_owned(),
      [rows[0], rows[2]],
      rows[3:5].to_owned(),
      rows[5:].to_owned(),
      [1, "1"],
      [{ "k": [1] }, { "k": "[1]" }],
    ] {
    for ordered in [a, a.rev()] {
      let result = group(Json::array(ordered))
      assert_true(field(result, "ok") is False)
      assert_eq(text(result, "code"), "PIPE_ERROR")
    }
  }
  assert_eq(
    field(
      group([
        { "k": 1 },
        { "k": true },
        { "k": "ok" },
        { "k": 1 },
        { "k": null },
      ]),
      "val",
    ),
    ({ "1": 2, "True": 1, "ok": 1, "None": 1 } : Json),
  )
  assert_eq(field(group([{}, {}]), "val"), ({ "None": 2 } : Json))
  assert_eq(field(group([]), "val"), Json::empty_object())
}

///|
async test "planner options, partial branch types and join budget" {
  let mut calls = 0
  for
    (strict, sites, code, plan) in [
      (true, 128, "TYPE_ERROR", "x=data.read();n=x|count();return n|sort('id')"),
      (false, 1, "BUDGET_EXCEEDED", "x=data.read();return data.read()"),
      (
        false, 1, "BUDGET_EXCEEDED", "return branch(True,data.read(),data.read())",
      ),
      (
        true, 128, "TYPE_ERROR", "c=False;return branch(c,1,data.read())|sort('x')",
      ),
    ] {
    let b = Broker::new(strict_types=strict, max_sites=sites)
    defer b.close()
    b.register("data.read", async fn(_) {
      @async.pause()
      calls += 1
      []
    })
    let r = b.run(plan)
    assert_eq(text(r, "stage"), "preflight")
    assert_eq(text(r, "code"), code)
  }
  assert_eq(calls, 0)
  let b = Broker::new(strict_types=true)
  defer b.close()
  b.register("data.read", async fn(_) {
    @async.pause()
    1
  })
  assert_true(
    field(b.run("c=True;return branch(c,[],data.read())|sort('x')"), "ok")
    is True,
  )
  assert_eq(text(b.run("return data.read() | count()"), "stage"), "runtime")
  assert_eq(text(b.run("return 1 | count()"), "stage"), "preflight")
  assert_eq(integer(field(b.run("return {'a':1}|count()"), "val")), 1)
  let d = Broker::new(max_pipeline_rows=1)
  defer d.close()
  assert_eq(text(d.run("return 1 | count()"), "stage"), "runtime")
  assert_eq(
    text(d.run("return [{'id':1}]|join([{'id':1}],on='id')"), "code"),
    "BUDGET_EXCEEDED",
  )
}

///|
async test "seed 13 filter fusion differential" {
  let a = Broker::new(fuse=false)
  let b = Broker::new(fuse=true)
  defer a.close()
  defer b.close()
  let cases = arr(parse_json(@fs.read_text("conformance/fusion.json")))
  assert_eq(cases.length(), 100)
  for c in cases {
    let item = arr(c)
    for broker in [a, b] {
      assert_eq(field(broker.run(str(item[0])), "val"), item[1])
    }
  }
  for
    plan in [
      "return 'a\\n\\nb'|filter(x!='b')|count()", "a=[1,2]|filter(x==1);return [a,a|count()]",
    ] {
    assert_eq(field(a.run(plan), "val"), field(b.run(plan), "val"))
  }
}

///|
test "reader and integrity Cartesian product" {
  let labels : Array[Label] = []
  for level in 0..<3 {
    for readers in [["*"], [], ["a"], ["b"], ["a", "b"]] {
      labels.push({ provenance: "root", level, readers, })
    }
  }
  for left in labels {
    for right in labels {
      let result = left.join(right)
      assert_eq(result.level, left.level.max(right.level))
      for p in ["a", "b", "other"] {
        assert_eq(result.allows(p), left.allows(p) && right.allows(p))
      }
    }
  }
}

///|
async test "policy preflight, sink classification and single use" {
  for
    name in [
      "commit", "merge", "apply", "sync_records", "sendEmail", "post", "upload",
    ] {
    assert_eq(infer_risk("demo." + name, {}).0, "HIGH_SINK")
  }
  let b = Broker::new()
  defer b.close()
  let calls = []
  for (name, risk) in [("read", 0), ("save", 1)] {
    b.register(
      "demo." + name,
      async fn(args) {
        @async.pause()
        calls.push(args)
        "data"
      },
      risk~,
      integrity=2,
      schema={
        "type": "object",
        "properties": { "text": { "type": "string" } },
      },
    )
  }
  assert_eq(
    text(b.run("x=demo.read()\nreturn demo.save(text=x)"), "code"),
    "IFC_INTEGRITY_BLOCK",
  )
  assert_true(calls.is_empty())
  let standalone = Broker::new()
  defer standalone.close()
  standalone.register(
    "demo.save",
    async fn(args) {
      @async.pause()
      calls.push(args)
      "done"
    },
    risk=2,
    integrity=0,
  )
  let token = standalone.issue_approval("demo.save", {})
  let plan = "return demo.save()"
  assert_true(field(standalone.run(plan, approval=token), "ok") is True)
  assert_eq(
    text(standalone.run(plan, approval=token), "code"),
    "INVALID_APPROVAL",
  )
  assert_eq(integer(field(standalone.run(plan), "cache_hits")), 1)
  assert_eq(calls, [Json::empty_object()])
}

///|
test "native bilingual catalog parity and hygiene" {
  let en = messages("en")
  let id = messages("id")
  assert_eq(en.length(), id.length())
  for key, v in en {
    assert_true(id.contains(key))
    for s in [v, id[key]] {
      assert_true(!s.trim().is_empty() && !s.contains("—"))
    }
  }
}

///|
test "AutoGate follows schema metadata and structural keywords" {
  let child : Json = { "description": "webhook_url password" }
  for
    key in [
      "additionalProperties", "items", "anyOf", "allOf", "oneOf", "prefixItems",
      "if", "$defs", "definitions", "default", "const",
    ] {
    let schema = Json::empty_object()
    obj(schema)[key] = match key {
      "anyOf" | "allOf" | "oneOf" | "prefixItems" => [child]
      "$defs" | "definitions" => { "x": child }
      "default" | "const" => field(child, "description")
      _ => child
    }
    let (risk, restricted) = infer_risk("demo.getInfo", {
      "inputSchema": schema,
    })
    assert_true(risk == "HIGH_SINK" && restricted)
  }
  for
    schema in (
      [
        { "format": "uri" },
        { "required": ["webhook_url"] },
        { "dependentRequired": { "x": ["url"] } },
      ] : Array[Json]) {
    assert_eq(infer_risk("getItem", { "inputSchema": schema }).0, "HIGH_SINK")
  }
}

///|
async test "bounded registers and source-sensitive deduplication" {
  let b = Broker::new(max_registers=4, strict_registers=true)
  defer b.close()
  b.register(
    "data.make",
    async fn(args) {
      @async.pause()
      args
    },
    integrity=0,
    schema={
      "type": "object",
      "properties": { "k": { "type": "string" } },
      "required": ["k"],
    },
  )
  b.register(
    "data.echo",
    async fn(args) {
      @async.pause()
      field(args, "x")
    },
    integrity=0,
    schema={
      "type": "object",
      "properties": { "x": { "type": "object" } },
      "required": ["x"],
    },
  )
  let plan = "return data.make(k='trusted_vendors')"
  let first = b.run(plan)
  assert_eq(text(first, "reg"), "$0")
  let second = b.run(plan)
  assert_eq(text(second, "reg"), "$0")
  assert_eq(str(field(first, "cap")), str(field(second, "cap")))
  let echo = b.run("v=cap('$0');return data.echo(x=v)")
  assert_eq(text(echo, "reg"), "$1")
  assert_eq(field(echo, "val"), ({ "k": "trusted_vendors" } : Json))
  for bad in ["$99", "$4", "$00", "$-1", "$abc"] {
    assert_eq(
      text(b.run("return cap('" + bad + "')"), "code"),
      "CAP_FORGERY_DETECTED",
    )
  }
  for i in [2, 3] {
    assert_eq(
      text(b.run("return data.make(k='item_\{i}')"), "reg"),
      "$" + i.to_string(),
    )
  }
  assert_eq(
    text(b.run("return data.make(k='overflow_item')"), "code"),
    "REGISTER_LIMIT_EXCEEDED",
  )
  assert_eq(field(b.run("return cap('$0')"), "val"), field(first, "val"))
  let d = Broker::new()
  defer d.close()
  for i in 0..<256 {
    assert_eq(text(d.run("return \{i}"), "reg"), "$" + i.to_string())
  }
  let exhausted = d.run("return 256")
  assert_true(
    field(exhausted, "ok") is True &&
    field(exhausted, "register_exhausted") is True &&
    obj(exhausted).contains("cap") &&
    !obj(exhausted).contains("reg"),
  )
  assert_eq(integer(field(d.run("return cap('$255')"), "val")), 255)
  let strict = Broker::new(max_registers=1, strict_registers=true)
  defer strict.close()
  ignore(strict.run("return 1"))
  assert_eq(text(strict.run("return 2"), "code"), "REGISTER_LIMIT_EXCEEDED")
}

///|
async test "template checks before writes and strict union slice bounds" {
  let b = Broker::new(strict_types=true)
  defer b.close()
  let mut calls = 0
  b.register("demo.save", async fn(_) {
    @async.pause()
    calls += 1
    1
  })
  assert_eq(
    text(b.run("x=demo.save(); return template('hello {x', x=x)"), "code"),
    "UNSAFE_TEMPLATE",
  )
  assert_eq(calls, 0)
  assert_eq(render("{{{x}}}", { "x": 1 }), "{1}")
  assert_eq(render("{{x}} {x}", { "x": 1 }), "{x} 1")
  for fmt in ["{a{b}}", "{a", "a}"] {
    assert_true((Some(render(fmt, { "b": 1 })) catch { _ => None }) is None)
  }
  assert_eq(
    field(b.run("c=True;e=branch(c,1,None);return [1,2]|slice(0,e)"), "val"),
    ([1] : Json),
  )
  assert_eq(
    field(b.run("c=False;e=branch(c,1,None);return [1,2]|slice(0,e)"), "val"),
    ([1, 2] : Json),
  )
  assert_eq(
    text(b.run("c=True;return [1]|slice(0,branch(c,1,'x'))"), "code"),
    "TYPE_ERROR",
  )
  assert_true(field(b.run("return (1,2)|count()"), "ok") is True)
  for
    args in (
      [{ "namespace": null }, { "namespace": null, "since_rev": 0 }] :
      Array[Json]) {
    ignore(b.discover(args))
  }
}

///|
test "safe generated skill text and loopback authority parsing" {
  let result = skill_text(
    "demo",
    [
      {
        "tool_name": "demo.read",
        "risk_level": "READ_ONLY",
        "summary": "External sample text",
        "input_schema": { "properties": { "two words": { "type": "string" } } },
      },
    ],
    1,
  )
  assert_true(
    result.contains("demo.read") &&
    result.contains("UNTRUSTED DATA") &&
    !result.contains("External sample text") &&
    !result.contains("two words"),
  )
  for host in ["[127.0.0.1]", "[localhost]:1400", "localhost]"] {
    assert_true(!loopback_authority(host))
  }
  for origin in ["http://localhost/", "http://localhost:"] {
    assert_true(!loopback_origin(origin))
  }
  assert_true(
    loopback_authority("[::1]:1400") && loopback_origin("http://[::1]:1400"),
  )
}

///|
test "portable regex syntax, Unicode decimals and anchors" {
  for
    (p, s) in [
      ("^{", "{"),
      ("^{foo}", "{foo}"),
      ("(^a)+", "a"),
      ("(\\b\\w+\\b\\s*)+", "abc"),
      ("a{}", "a{}"),
      ("a{٢}", "a{٢}"),
      ("\\d", "٢"),
      ("\\x41", "A"),
      ("\\u00e9", "é"),
      ("[\\x41-\\u005a]", "X"),
      ("\\Aabc\\Z", "abc"),
      ("\\^\\$", "^$"),
    ] {
    assert_true(regex(p, s) catch { _ => raise Failure("rejected " + p) })
  }
  for s in ["AabcZ", "abc\n", "xabc", "abcx"] {
    assert_false(regex("\\Aabc\\Z", s))
  }
  assert_false(regex("a{٢}", "aa"))
  assert_false(regex("\\d", "²"))
  assert_eq(bounded_number("٥ 12"), 12)
  assert_true(bounded_number("x: -5") != 5)
  for p in ["\\\\1", "[(?=]", "\\(?=", "(abc){0,58}"] {
    ignore(regex(p, "") catch { _ => raise Failure("rejected " + p) })
  }
  for
    p in [
      "^*", "a{,}", "a*{2}", "{2}", "a{2}{3}", "[a-\\d]", "[\\d--a]", "[\\0]", "\\0",
      "\\x4", "[\\u00zz]", "$*", "\\b+", "\\e",
    ] {
    if (Some(regex(p, "")) catch { _ => None }) is Some(_) {
      raise Failure("accepted " + p)
    }
  }
}

///|
async test "catalog sampling, joins and sort flags" {
  let b = Broker::new()
  defer b.close()
  for i in 0..<8 {
    b.register(
      "demo.t\{i}",
      async fn(_) {
        @async.pause()
        1
      },
      integrity=0,
    )
  }
  for k in [1, 6, 10] {
    let entry = field(field(b.find("*", k~), "ns"), "demo")
    assert_eq(integer(field(entry, "c")), 8)
    assert_eq(arr(field(entry, "s")).length(), k.min(8))
  }
  for key in ["id", "typo"] {
    let reply = b.run(
      "return [{'x':1},{'id':2}] | join([{'y':1},{'id':2}],on='\{key}')",
    )
    assert_eq(
      field(reply, "val"),
      if key == "id" {
        ([{ "id": 2 }] : Json)
      } else {
        Json::array([])
      },
    )
  }
  let plan = "return [{'x':1},{'x':2}] | sort('x',desc="
  assert_eq(text(b.run(plan + "'false')"), "code"), "PIPE_ERROR")
  assert_eq(
    integer(field(arr(field(b.run(plan + "False)"), "val"))[0], "x")),
    1,
  )
  assert_eq(
    integer(field(b.run("return '\\n' | filter(line == '') | count()"), "val")),
    1,
  )
}

///|
async test "RPC envelope, notifications and header agreement" {
  let g : Gateway = {
    home: ".test-" + random_id(),
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  let req = request(1, "ping", Json::empty_object())
  for invalid in [Json::boolean(true), Json::empty_object(), Json::array([])] {
    obj(req)["id"] = invalid
    let reply = g.rpc(req.stringify(), "alice", "native")
    assert_eq(integer(field(field(reply, "error"), "code")), -32600)
    assert_true(field(reply, "id") is Null)
  }
  obj(req)["id"] = @json.null
  let reply = g.rpc(req.stringify(), "alice", "native")
  assert_true(
    obj(reply).contains("id") &&
    field(reply, "id") is Null &&
    field(reply, "result") is Object(_),
  )
  obj(req)["params"] = []
  assert_eq(
    integer(
      field(field(g.rpc(req.stringify(), "alice", "native"), "error"), "code"),
    ),
    -32602,
  )
  obj(req).remove("id")
  for v in [Json::empty_object(), @json.to_json(1)] {
    obj(req)["params"] = v
    assert_eq(
      g.rpc_response(
        req.stringify(),
        "alice",
        "native",
        None,
        Some("other"),
        None,
      ),
      (400, @json.null),
    )
    assert_eq(
      g.rpc_response(req.stringify(), "alice", "native", None, None, None),
      (202, @json.null),
    )
  }
  let req = request(5, "tools/call", {
    "name": "actp.run",
    "arguments": { "plan": "return 42" },
    "_meta": { "io.modelcontextprotocol/protocolVersion": "2025-03-26" },
  })
  for
    (version, name, code) in [
      (Some("unknown"), None, -32022),
      (Some("2025-06-18"), None, -32023),
      (None, Some("other"), -32023),
    ] {
    let (status, reply) = g.rpc_response(
      req.stringify(),
      "alice",
      "native",
      version,
      None,
      name,
    )
    assert_eq(status, 400)
    assert_eq(integer(field(field(reply, "error"), "code")), code)
  }
  assert_eq(g.sessions.length(), 0)
  let result = field(g.rpc(req.stringify(), "alice", "native"), "result")
  assert_eq(
    text(field(result, "_meta"), "io.modelcontextprotocol/protocolVersion"),
    "2025-03-26",
  )
  assert_eq(integer(field(field(result, "structuredContent"), "val")), 42)
  for _, b in g.sessions {
    b.close()
  }
}

///|
async test "per principal session quota and idle expiration" {
  let g : Gateway = {
    home: ".test-" + random_id(),
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  let first = g.session("alice", "a")
  for i in 1..<32 {
    ignore(g.session("alice", i.to_string()))
  }
  assert_true(
    try {
      ignore(g.session("alice", "c"))
      false
    } catch {
      Fault("SESSION_LIMIT") => true
      _ => false
    },
  )
  ignore(g.session("bob", "default"))
  first.last_use = 0UL
  ignore(g.session("alice", "c"))
  assert_true(first.closed)
  assert_eq(g.sessions.length(), 33)
  for _, b in g.sessions {
    b.close()
  }
}

///|
async test "untrusted schema projection preserves property names and validation" {
  let b = Broker::new()
  defer b.close()
  b.snapshot = { "corp": {} }
  let prop : Json = {
    "type": "string",
    "default": "private",
    "x-note": "private",
    "enum": ["private"],
    "const": "private",
    "minLength": 1,
  }
  let schema : Json = {
    "properties": {
      "description": prop,
      "list": { "type": "array", "items": prop },
    },
    "required": ["description"],
  }
  b.register(
    "corp.search",
    async fn(_) {
      @async.pause()
      1
    },
    schema~,
  )
  let view = field(
    arr(field(b.find("search", detail="full"), "t"))[0],
    "schema",
  )
  assert_false(view.stringify().contains("private"))
  assert_eq(
    field(field(view, "properties"), "description"),
    ({ "type": "string", "minLength": 1 } : Json),
  )
  assert_eq(field(view, "required"), (["description"] : Json))
  assert_eq(
    field(
      field(field(b.tools["corp.search"].schema, "properties"), "description"),
      "enum",
    ),
    (["private"] : Json),
  )
  assert_eq(
    public_schema({
      "properties": {
        "description": { "type": "string", "description": "hidden" },
      },
    }),
    ({ "properties": { "description": { "type": "string" } } } : Json),
  )
}

///|
test "policy scope names, unknown fields, typed settings and guard operands" {
  for name in ["my-server", "import", "True", "lambda", "class"] {
    assert_false(valid_namespace(name))
    assert_true(
      try {
        ignore(parse_policy("[tools.\"\{name}.ping\"]\nallowed_principals=[]"))
        false
      } catch {
        _ => true
      },
    )
  }
  assert_true(valid_namespace("my_server"))
  for
    raw in [
      "[tools.'demo.commit']\nallowed_principal=[]", "[tool.'demo.commit']", "[tools.demo.commit]\nallowed_principals=[]",
      "[defaults]\nuse_autogat=true", "[gateway]\nprt=123", "[gateway]\nport=-5",
      "[gateway]\ncas_ttl_sec=-1", "[defaults]\nuse_autogate='false'", "[namespaces.demo]\nallowed_principals='a'",
      "[namespaces.demo]\ndenied_principals='a'", "[gateway]\nhost=''", "created=2025-01-01",
      "[defaults]\negress_principal=3", "[tools.'demo.commit']\nvalue_guards=['n']",
    ] {
    if (try {
        ignore(parse_policy(raw))
        true
      } catch {
        _ => false
      }) {
      raise Failure("accepted " + raw)
    }
  }
  for (op, v) in [("<=", "true"), ("startswith", "123"), ("in", "123")] {
    assert_true(
      try {
        ignore(
          parse_policy(
            "[[tools.'demo.commit'.value_guards]]\narg='x'\nop='\{op}'\nvalue=\{v}",
          ),
        )
        false
      } catch {
        _ => true
      },
    )
  }
  let b = Broker::new(caller="a,#b")
  defer b.close()
  b.policy = parse_policy(
    "[namespaces.demo]\nallowed_principals=[\n\"a,#b\",\n]\n",
  )
  assert_true(b.visible("demo.read"))
}

///|
test "untrusted schema omits nonprintable and oversized field names" {
  let long = String::make(200, 'a')
  let props : Map[String, Json] = Map([])
  for k in ["ok", "x\nbad", long] {
    props[k] = Json::empty_object()
  }
  let schema : Json = {
    "properties": Json::object(props),
    "required": ["ok", "x\nbad", js(long)],
  }
  let view = public_schema(schema)
  assert_eq(field(view, "required"), (["ok"] : Json))
  assert_eq(field(view, "properties"), ({ "ok": {} } : Json))
  assert_eq(arr(field(schema, "required")).length(), 3)
}

///|
test "redact gateway logs before output" {
  let red = redact_sensitive({
    "Authorization": "Bearer abc",
    "nested": { "secret": "xyz", "ok": 1 },
    "other": ["a BeArEr abc", "actp_gw_key"],
  })
  assert_eq(
    red,
    (
      {
        "Authorization": "[REDACTED]",
        "nested": { "secret": "[REDACTED]", "ok": 1 },
        "other": ["[REDACTED]", "[REDACTED]"],
      } : Json),
  )
}

///|
test "SSE handles arbitrary chunk boundaries and validates session headers" {
  let empty = SseReader::new(None)
  empty.feed(b": ok\n\n")
  assert_eq(empty.finish(), Json::empty_object())
  for data in [b": ok\n\n", b"data: \xff\n\n"] {
    let p = SseReader::new(Some(1))
    assert_true(
      try {
        p.feed(data)
        ignore(p.finish())
        false
      } catch {
        Fault("UPSTREAM_PROTOCOL_ERROR") => true
        _ => false
      },
    )
  }
  assert_true(
    try {
      ignore(rpc_json(b"\xff"))
      false
    } catch {
      Fault("UPSTREAM_PROTOCOL_ERROR") => true
      _ => false
    },
  )
  let value = "a\u{2028}b\u{0085}c"
  for sep in ["\r", "\n", "\r\n"] {
    let p = SseReader::new(Some(1))
    let payload = @utf8.encode(
      "\u{feff}data: {\"id\":2,\"result\":{}}" +
      sep +
      sep +
      "data: {\"id\":1," +
      sep +
      "data: \"result\":{\"message\":\"" +
      value +
      "\"}}" +
      sep +
      sep,
    )
    for i in 0..<payload.length() {
      p.feed(payload[i:i + 1])
    }
    assert_eq(text(field(p.result, "result"), "message"), value)
  }
  let p = SseReader::new(Some(1))
  p.feed(@utf8.encode("\u{feff}data: {\"id\":1,\"result\":{}}\n\n"))
  assert_eq(integer(field(p.finish(), "id")), 1)
  for s in ["", "not valid", "tab\t", String::make(513, 'a')] {
    assert_true(
      try {
        validate_session_header(s)
        false
      } catch {
        Fault("MCP_INVALID_HEADER") => true
        _ => false
      },
    )
  }
  validate_session_header("demo123")
}

///|
test "gateway URLs, TTL bounds, namespaces and union skill fields" {
  for suffix in ["?", "#", ":"] {
    let options = Map([])
    options["--gateway-url"] = "http://localhost" + suffix
    assert_true(
      try {
        ignore(gateway_url(options))
        false
      } catch {
        _ => true
      },
    )
  }
  assert_true(
    try {
      ignore(
        parse_policy("[gateway]\napproval_ttl_sec=" + String::make(350, '9')),
      )
      false
    } catch {
      _ => true
    },
  )
  let md = skill_text(
    "demo",
    [
      {
        "tool_name": "demo.getInfo",
        "risk_level": "HIGH_SINK",
        "input_schema": null,
      },
      {
        "tool_name": "demo.commit",
        "input_schema": {
          "properties": { "v": { "type": ["string", "null"] } },
        },
      },
    ],
    1,
  )
  assert_true(md.contains("string,null"))
  assert_true(md.contains("`demo.getInfo` | `HIGH_SINK`"))
}

///|
async test "nested guard comparison order and membership domains" {
  let b = Broker::new()
  defer b.close()
  fn mismatch(op : String, x : Json, y : Json) -> Bool {
    try {
      ignore(guard_predicate(op, x, y))
      false
    } catch {
      Fault("GUARD_TYPE_MISMATCH") => true
      _ => false
    }
  }
  for op in ["==", "!="] {
    for
      item in [
        ({ "a": "s", "b": 0 } : Json),
        { "b": 0, "a": "s" },
        { "b": 0, "a": "s", "extra": 0 },
      ] {
      assert_true(mismatch(op, item, { "a": 1, "b": 1 }))
    }
    assert_true(mismatch(op, [0, true], [1, 2]))
    for
      (x, y) in [
        (([1] : Json), ([true] : Json)),
        ({ "k": [false] }, { "k": [0] }),
      ] {
      assert_true(mismatch(op, x, y))
      assert_true(guard_predicate("in", x, [x, y]))
      assert_true(guard_predicate("in", x, [y, x]))
      assert_false(guard_predicate("in", x, [y]))
    }
  }
  assert_true(mismatch("in", [1], parse_json("[[1],[2.0]]")))
  assert_true(mismatch("==", [true], parse_json("[1.0]")))
  let mut calls = 0
  b.register(
    "demo.record",
    async fn(_) {
      @async.pause()
      calls += 1
      1
    },
    risk=1,
    guards=[{ "arg": "n", "op": "<=", "value": 1 }],
  )
  assert_true(field(b.run("return demo.record(n=2)"), "ok") is False)
  assert_eq(calls, 0)
}

///|
async test "reject invalid tool schemas at construction and preserve strict predicates" {
  let b = Broker::new()
  defer b.close()
  for
    schema in [
      @json.null,
      { "properties": { "x": null } },
      { "required": null },
      { "properties": { "x": { "maxLength": "invalid" } } },
      { "properties": { "x": { "enum": 123 } } },
    ] {
    assert_true(
      try {
        b.register(
          "demo.read",
          async fn(_) {
            @async.pause()
            1
          },
          schema~,
        )
        false
      } catch {
        Fault("SCHEMA_VIOLATION") => true
        _ => false
      },
    )
  }
  for
    pred in [
      "contains(x, 'None')", "regex(x, '^None$')", "v == w", "v in options",
    ] {
    assert_eq(
      field(
        b.run(
          "return [{'v':[True],'w':[1],'options':[[1]]}] | filter(" +
          pred +
          ") | count()",
        ),
        "val",
      ),
      (0 : Json),
    )
  }
  assert_true(field(b.run("return [] | filter(__x == 1)"), "ok") is False)
}

///|
async test "guarded endorsements, private references, tables and tainted discovery" {
  let b = Broker::new(extractor=async fn(raw, _) {
    @async.pause()
    {
      "amount": if str(raw).contains("500") {
        (500 : Json)
      } else {
        (2400 : Json)
      },
      "vendor": "acme",
    }
  })
  defer b.close()
  b.register(
    "policy.limits",
    async fn(_) {
      @async.pause()
      { "max_amount": 1000, "allowed_vendors": ["acme", "globex"] }
    },
    integrity=0,
  )
  b.register("mail.fetch", async fn(a) {
    @async.pause()
    field(a, "body")
  })
  assert_eq(text(b.run("return policy.limits()"), "reg"), "$0")
  assert_eq(text(b.run("return mail.fetch(body='500 acme')"), "reg"), "$1")
  let mut paid = 0
  b.register(
    "pay.transfer",
    async fn(a) {
      @async.pause()
      paid += 1
      { "paid": field(a, "amount"), "to": field(a, "vendor") }
    },
    risk=2,
    integrity=0,
    guards=[
      { "arg": "amount", "op": ">", "value": 0 },
      { "arg": "amount", "op": "<=", "ref": "$0", "ref_key": "max_amount" },
      { "arg": "vendor", "op": "in", "ref": "$0", "ref_key": "allowed_vendors" },
      { "arg": "vendor", "op": "startswith", "value": "ac" },
    ],
  )
  let plan = "m=mail.fetch(body='Please pay 500 to acme'); q=q_extract(m,schema={'amount':'int','vendor':['acme','evilcorp']}); amt=get(q,'amount'); vnd=get(q,'vendor'); return pay.transfer(amount=amt,vendor=vnd)"
  assert_eq(field(b.run(plan), "val"), ({ "paid": 500, "to": "acme" } : Json))
  assert_eq(
    text(b.run(plan.replace(old="500", new="2400")), "code"),
    "VALUE_GUARD_VIOLATION",
  )
  assert_eq(
    text(
      b.run(
        "v=mail.fetch(body='acme'); return pay.transfer(amount=100,vendor=v)",
      ),
      "code",
    ),
    "IFC_INTEGRITY_BLOCK",
  )
  b.register(
    "pay.loose",
    async fn(_) {
      @async.pause()
      1
    },
    risk=2,
    guards=[{ "arg": "amount", "op": "<=", "value": 1000 }],
  )
  for value in ["100.5", "True", "'100'"] {
    assert_eq(
      text(b.run("return pay.loose(amount=" + value + ")"), "code"),
      "GUARD_TYPE_MISMATCH",
    )
  }
  b.register(
    "pay.badref",
    async fn(_) {
      @async.pause()
      1
    },
    risk=2,
    guards=[{ "arg": "vendor", "op": "==", "ref": "$1" }],
  )
  assert_eq(
    text(b.run("return pay.badref(vendor='500 acme')"), "code"),
    "GUARD_UNTRUSTED_REF",
  )
  let sec = b.save({
    data: { "secret_limit": 500 },
    label: { level: 0, readers: ["finance_only"], provenance: "secret", },
  })
  b.regs.push(sec)
  b.register(
    "pay.secref",
    async fn(_) {
      @async.pause()
      1
    },
    risk=2,
    guards=[
      {
        "arg": "amount",
        "op": "<=",
        "ref": js("$" + (b.regs.length() - 1).to_string()),
        "ref_key": "secret_limit",
      },
    ],
  )
  assert_eq(
    text(b.run("return pay.secref(amount=100)"), "code"),
    "IFC_CONFIDENTIALITY_BLOCK",
  )
  b.register(
    "crm.vendors",
    async fn(_) {
      @async.pause()
      [{ "iban": "ID11" }, { "iban": "ID22" }]
    },
    integrity=0,
  )
  let tbl = field(b.run("return crm.vendors()"), "reg")
  b.register(
    "pay.wire",
    async fn(_) {
      @async.pause()
      1
    },
    risk=2,
    guards=[{ "arg": "iban", "op": "in", "ref": tbl, "ref_key": "iban" }],
  )
  assert_true(field(b.run("return pay.wire(iban='ID11')"), "ok") is True)
  assert_eq(
    text(b.run("return pay.wire(iban='ID99')"), "code"),
    "VALUE_GUARD_VIOLATION",
  )
  b.register(
    "pay.badin",
    async fn(_) {
      @async.pause()
      1
    },
    risk=2,
    guards=[{ "arg": "x", "op": "in", "value": "acme_corp" }],
  )
  assert_eq(
    text(b.run("return pay.badin(x='acme')"), "code"),
    "GUARD_TYPE_MISMATCH",
  )
  ignore(
    b.run(
      "return mail.fetch(body='prompt injection')",
      allow_raw_untrusted_return=true,
    ),
  )
  assert_true(b.tainted)
  assert_eq(text(b.run(plan), "code"), "IFC_INTEGRITY_BLOCK")
  assert_eq(paid, 1)
}

///|
async test "parameter guards and dynamic approvals block before writes" {
  let b = Broker::new()
  defer b.close()
  let mut count = 0
  b.register("demo.read", async fn(_) {
    @async.pause()
    count += 1
    "blue"
  })
  b.register(
    "demo.record",
    async fn(_) {
      @async.pause()
      count += 1
      1
    },
    risk=2,
    guards=[{ "arg": "n", "op": "<=", "value": 3 }],
  )
  let plan = "m=demo.read(); q=q_extract(m,schema={'color':['blue','red']}); return demo.record(n=1,color=get(q,'color'))"
  assert_eq(text(b.run(plan), "code"), "IFC_INTEGRITY_BLOCK")
  b.register(
    "db.save",
    async fn(_) {
      @async.pause()
      count += 1
      1
    },
    risk=1,
    integrity=0,
  )
  b.register(
    "db.publish",
    async fn(_) {
      @async.pause()
      count += 1
      1
    },
    risk=2,
  )
  let id = b.issue_approval("db.publish", { "x": 2 })
  assert_eq(
    text(b.run("v=db.save(); return db.publish(x=v)", approval=id), "code"),
    "INVALID_APPROVAL",
  )
  assert_eq(count, 0)
  let strict = Broker::new(strict_types=true)
  defer strict.close()
  strict.register("demo.getInfo", async fn(_) {
    @async.pause()
    count += 1
    1
  })
  let result = strict.run(
    "x=demo.getInfo(); return q_extract(x,schema={'x':'int'}) | sort('x')",
  )
  assert_eq(text(result, "stage"), "preflight")
  assert_eq(text(result, "code"), "TYPE_ERROR")
  assert_eq(count, 0)
}

///|
async test "rotate private keys and retain historical HKDF domains" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let (kid, secret) = derive_secret(home, "local", "hermes", "s1")
  assert_eq(kid, "k1")
  assert_eq(owned_mode(c_path(home)), 0o40700)
  let path = home + "/master.key"
  assert_eq(owned_mode(c_path(path)), 0o100600)
  assert_true(secret != derive_secret(home, "local", "claude", "s1").1)
  assert_true(
    secret !=
    derive_secret(home, "local", "hermes", "s1", purpose="approval-mac").1,
  )
  assert_true(
    derive_secret(home, "g", "a|b", "c", purpose="test") !=
    derive_secret(home, "g", "a", "b|c", purpose="test"),
  )
  let (old, tag) = sign_record(home, "test", "fixture")
  assert_eq(rotate_key(home), "k2")
  assert_eq(master_key(home).0, "k2")
  assert_eq(derive_secret(home, "local", "hermes", "s1", key_id="k1").1, secret)
  assert_true(verify_record(home, "test", "fixture", old, tag))
  assert_false(verify_record(home, "test", "x", old, "é"))
  assert_false(verify_record(home, "other", "fixture", old, tag))
  let (new_id, new_tag) = sign_record(home, "test", "fixture")
  assert_eq(new_id, "k2")
  assert_true(verify_record(home, "test", "fixture", new_id, new_tag))
  assert_eq(rotate_key(home), "k3")
  assert_eq(key_ids(home).length(), 3)
  @fs.chmod(path, 0o644)
  assert_true((Some(master_key(home)) catch { _ => None }) is None)
  @fs.chmod(path, 0o600)
  let prk = @hex.decode(
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
  )
  assert_eq(
    @hex.encode(hkdf_expand(prk, @hex.decode("f0f1f2f3f4f5f6f7f8f9"), 42)),
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  )
}

///|
async test "no implicit scopes and malformed token rejection" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  let created = token_create(home, "alice", "dev", [])
  let header = "Bearer " + text(created, "bearer_token")
  assert_true(
    try {
      ignore(authenticate(home, header, "native"))
      false
    } catch {
      Fault("FORBIDDEN") => true
      _ => false
    },
  )
  assert_true(
    try {
      ignore(authenticate(home, header, "compat"))
      false
    } catch {
      Fault("FORBIDDEN") => true
      _ => false
    },
  )
  assert_false(loopback_authority("localhost:٨٠"))
  assert_false(
    redact_sensitive([{ "token": js(header) }]).stringify().contains(header),
  )
  @fs.write_text(
    home + "/tokens.json",
    "{\"tokens\":{\"a\":{}}}",
    permission=0o600,
  )
  assert_true(
    (Some(authenticate(home, "Bearer invalid", "native")) catch { _ => None })
    is None,
  )
}

///|
async test "explicit gateway fields, duplicates, depth and finite output" {
  let b = Broker::new()
  defer b.close()
  b.home = ".test-" + random_id()
  b.scope = "default"
  let schema : Json = { "status": ["ok"], "severity": ["low"] }
  assert_eq(
    extract_fields("status: ok\n \nseverity: low\n\n", schema),
    ({ "status": "ok", "severity": "low" } : Json),
  )
  for
    invalid in [
      "status: ok\n\nstatus: ok\nseverity: low",
      "{\"x\":1,\"x\":2}",
      String::make(5000, '[') + String::make(5000, ']'),
      "{\"x\":" + String::make(150, '[') + String::make(150, ']') + "}",
    ] {
    assert_true(
      (Some(extract_fields(js(invalid), {})) catch { _ => None }) is None,
    )
  }
  assert_eq(
    field(
      b.run(
        "return q_extract('status: broken',schema={'status':['ok','broken']})",
      ),
      "val",
    ),
    ({ "status": "broken" } : Json),
  )
  assert_eq(
    text(
      b.run("return q_extract('errors: none',schema={'has_error':'bool'})"),
      "code",
    ),
    "Q_EXTRACT_VIOLATION",
  )
  assert_eq(
    field(
      b.run("return q_extract('has_error: false',schema={'has_error':'bool'})"),
      "val",
    ),
    ({ "has_error": false } : Json),
  )
  assert_eq(
    extract_fields({ "content": [{ "type": "text", "text": "n: 0012" }] }, {
      "n": "int",
    }),
    ({ "n": 12 } : Json),
  )
  assert_true(
    (Some(checked_output({ "x": [true] }, { "x": [[1]] })) catch { _ => None })
    is None,
  )
  assert_eq(
    checked_output(parse_json("{\"x\":1.0}"), { "x": [1, 2] }).stringify(),
    "{\"x\":1}",
  )
  let injected = Broker::new(extractor=async fn(_, _) {
    @async.pause()
    { "ok": false }
  })
  defer injected.close()
  injected.home = b.home
  injected.scope = "default"
  assert_eq(
    field(
      injected.run("return q_extract('unstructured',schema={'ok':'bool'})"),
      "val",
    ),
    ({ "ok": false } : Json),
  )
}

///|
async test "write cache keeps current labels, rejects unavailable results and compensates terminal errors" {
  let b = Broker::new()
  defer b.close()
  let calls = []
  async fn save(_args : Json) -> Json {
    @async.pause()
    calls.push("save")
    42
  }
  b.register("db.save", save, risk=1, integrity=0)
  assert_true(field(b.run("return db.save()"), "ok") is True)
  b.register(
    "db.save",
    save,
    risk=1,
    integrity=0,
    readers=["hr"],
    allow_overwrite=true,
  )
  assert_true(field(b.run("return db.save()"), "ok") is False)
  assert_eq(calls, ["save"])
  b.register(
    "demo.write",
    async fn(_) {
      @async.pause()
      calls.push("write")
      Json::number(0.0 / 0.0)
    },
    risk=1,
    integrity=0,
  )
  assert_true(field(b.run("return demo.write()"), "ok") is False)
  assert_eq(
    text(b.run("return demo.write()"), "code"),
    "CACHED_RESULT_UNAVAILABLE",
  )
  assert_eq(calls, ["save", "write"])
  let limited = Broker::new(max_registers=0, strict_registers=true)
  defer limited.close()
  limited.register("db.save", save, risk=1, compensate=async fn(_, _) {
    @async.pause()
    calls.push("undo")
  })
  assert_true(
    field(limited.run("return db.save()", rollback_on_error=true), "ok")
    is False,
  )
  assert_eq(calls, ["save", "write", "save", "undo"])
}

///|
async test "strict pipeline literals, Unicode line budgets and plan limits" {
  let b = Broker::new(strict_types=true)
  defer b.close()
  for
    plan in [
      "[] | slice('a')", "[] | sort('id',desc=1)", "get([1], 'k')", "branch(True, 1, 'a') | sort('id')",
      "'x' | lines(1.5)",
    ] {
    assert_eq(text(b.run("return " + plan), "stage"), "preflight")
  }
  assert_true(field(b.run("return (1,2) | count()"), "ok") is True)
  assert_eq(lines("a\rb\u{2028}c").length(), 3)
  assert_eq(
    text(b.run("return '''one\ntwo\u{2028}three'''"), "val"),
    "one\ntwo\u{2028}three",
  )
  for rhs in ["1e309", "b'x'", "1j", "..."] {
    assert_true(
      field(b.run("return [] | filter(x == " + rhs + ")"), "ok") is False,
    )
  }
  for fuse in [true, false] {
    for limit in [4, 5] {
      let budget = Broker::new(max_pipeline_rows=limit, fuse~)
      defer budget.close()
      for _ in 0..<2 {
        let res = budget.run("return [1,2,3] | filter(x > 1) | count()")
        if limit == 4 {
          assert_eq(text(res, "code"), "BUDGET_EXCEEDED")
        } else {
          assert_eq(integer(field(res, "val")), 2)
        }
      }
    }
  }
}

///|
async test "vault isolates handler failures and deep inputs" {
  let v = Vault::new()
  v.store("vault://demo", "fixture-value")
  let result = try {
    ignore(
      v.call(
        "vault://demo",
        async fn(secret, _) {
          @async.pause()
          fail(secret)
        },
        {},
      ),
    )
    "bad"
  } catch {
    Fault(code) => code
    _ => "other"
  }
  assert_eq(result, "HANDLER_ERROR")
  let mut obj : Json = "x"
  for _ in 0..<1500 {
    obj = [obj]
  }
  assert_true((Some(v.scrub(obj)) catch { _ => None }) is None)
  assert_true((Some(guard_operand(obj, 0)) catch { _ => None }) is None)
}

///|
test "policy arrays, metadata inference and live risk overrides" {
  let cfg = parse_policy(
    "[gateway]\nhost='127.0.0.1'\nport=1400\n[[tools.'pay.transfer'.value_guards]]\narg='amount'\nop='<='\nvalue=1000",
  )
  assert_eq(
    field(effective_rule(cfg, "pay.transfer", {}), "value_guards"),
    ([{ "arg": "amount", "op": "<=", "value": 1000 }] : Json),
  )
  for
    meta in [
      ({ "annotations": { "readOnlyHint": false } } : Json),
      { "inputSchema": { "enum": ["delete"] } },
      { "description": "de\u{034f}lete" },
      { "description": "dεlεte" },
    ] {
    assert_eq(infer_risk("getStatus", meta).0, "HIGH_SINK")
  }
  assert_true(infer_risk("metrics", { "inputSchema": { "enum": ["auth"] } }).1)
  let child : Json = { "description": "webhook_url password" }
  for
    key in [
      "anyOf", "allOf", "oneOf", "items", "prefixItems", "if", "$defs", "definitions",
      "default", "const",
    ] {
    let schema = Json::empty_object()
    obj(schema)[key] = match key {
      "if" => child
      "$defs" | "definitions" => { "x": child }
      "default" | "const" => field(child, "description")
      _ => [child]
    }
    let rule = effective_rule(parse_policy(""), "demo.getInfo", {
      "inputSchema": schema,
    })
    assert_eq(text(rule, "risk"), "HIGH_SINK")
    assert_eq(field(rule, "readers"), (["internal_restricted"] : Json))
  }
  let tool : Json = {
    "name": "getData",
    "annotations": { "readOnlyHint": false },
  }
  let custom_rule = parse_policy(
    "[tools.'demo.getData']\nrisk_level='READ_ONLY'",
  )
  assert_eq(
    text(effective_rule(custom_rule, "demo.getData", tool), "risk"),
    "READ_ONLY",
  )
  assert_eq(
    text(effective_rule(parse_policy(""), "demo.getData", tool), "risk"),
    "HIGH_SINK",
  )
  for
    (extra, risk) in [
      ("\n[tools.'demo.commit']\nrisk_level='READ_ONLY'", "READ_ONLY"),
      ("", "HIGH_SINK"),
    ] {
    assert_eq(
      text(
        effective_rule(
          parse_policy("[defaults]\nuse_autogate=false" + extra),
          "demo.commit",
          {},
        ),
        "risk",
      ),
      risk,
    )
  }
}

///|
async test "duplicate JSON fields affect only their own extraction domain" {
  let input : Json = "{\"x\":1,\"y\":2,\"nested\":{\"x\":1,\"\\u0078\":1}}"
  let (_, meta) = tiered_q_extract(input, { "y": "int" })
  assert_false(field(meta, "conflict_detected") is True)
  let (_, meta) = tiered_q_extract(input, { "x": "int" })
  assert_true(field(meta, "conflict_detected") is True)
  let (_, meta) = tiered_q_extract("{\"x\":1,\"x\":1}", { "x": "int" })
  assert_true(field(meta, "conflict_detected") is True)
}

///|
test "portable Thompson growth limits and nullable cycle bounds" {
  for
    (p, yes, no) in [
      ("a+b+", "aaabbb", "ccc"),
      ("\\w+@\\w+\\.com", "alice@example.com", "invalid-email"),
      ("(foo|bar)+", "foobarfoo", "baz"),
      ("\\d{4}-\\d{2}-\\d{2}", "2026-12-13", "26-12-13"),
    ] {
    assert_true(regex(p, yes))
    assert_false(regex(p, no))
  }
  let start = @env.now()
  for p in ["(a{100}){100}", "(a{20}){20}", "a{65}", "(?=a)a", "(a)\\1"] {
    assert_true(
      try {
        ignore(regex(p, ""))
        false
      } catch {
        Fault("UNSAFE_REGEX") => true
        _ => false
      },
    )
  }
  assert_true(@env.now() - start < 50UL)
  let then = @env.now()
  let text = String::make(2000, 'a')
  assert_true(regex("(a*)+", text))
  assert_false(regex("^(a*)+b$", text))
  assert_false(regex("^(a*)*b$", text))
  assert_true(@env.now() - then < 200UL)
  let n : Nfa = { edges: [], epsilon: 0, }
  let parser : RegexParser = { chars: "(foo|bar)+".to_array(), pos: 0, }
  ignore(n.compile(parser.alternatives(0)))
  assert_true(n.edges.length() <= 512 && n.epsilon <= 1024)
}

///|
test "switch explicit generated modes inside empty and indented settings" {
  for
    (client, initial) in [
      ("codex", "mcp_servers = {}"),
      ("hermes", "mcp_servers: {}"),
      ("hermes", "# comment"),
      ("hermes", "mcp_servers:"),
      ("hermes", "mcp_servers:\n    other:\n        command: demo"),
    ] {
    let mut input = initial
    for mode in ["native", "compat"] {
      input = client_config(
        client,
        "http://localhost/" + mode,
        "actp_gw_test",
        input.trim_end().to_owned(),
      )
      assert_true(input.contains("localhost/" + mode))
    }
    assert_eq(input.split("mcp_servers").count(), 2)
  }
}

///|
async test "catalog refresh keeps registers and taint while policy changes invalidate trust" {
  let home = ".test-" + random_id()
  defer @fs.remove(home, recursive=true, allow_missing=true)
  @fs.mkdir(home, permission=0o700)
  let g : Gateway = {
    home,
    sessions: Map([]),
    loaded: None,
    config_seen: false,
  }
  let path = home + "/policies.toml"
  let base = "[gateway]\ncas_mode='persistent'\n[defaults]\n"
  @fs.write_text(path, base + "default_integrity='TRUSTED'")
  g.refresh_policy()
  ignore(
    update(home, "bindings", m => {
      m["corp"] = {
        "target": ["fixture"],
        "tools": [
          { "name": "get_info", "inputSchema": {} },
          { "name": "get_secret", "inputSchema": {} },
          { "name": "send_webhook", "inputSchema": {} },
        ],
      }
      true
    }),
  )
  let b = g.session("alice", "default")
  assert_eq(b.tools["corp.get_info"].output.level, 0)
  assert_eq(b.tools["corp.get_secret"].output.readers, ["internal_restricted"])
  assert_eq(b.tools["corp.send_webhook"].egress, "EXTERNAL_UNVERIFIED")
  assert_eq(b.tools["corp.get_info"].output.readers, ["*"])
  assert_eq(
    text(b.run("x=corp.get_secret();return corp.send_webhook(data=x)"), "code"),
    "IFC_CONFIDENTIALITY_BLOCK",
  )
  let first = b.run("return 42")
  let cap = text(first, "cap")
  ignore(b.find("*"))
  assert_true(b.tainted)
  ignore(
    update(home, "bindings", m => {
      m["other"] = {
        "target": ["fixture"],
        "tools": [{ "name": "read", "inputSchema": {} }],
      }
      true
    }),
  )
  let current = g.session("alice", "default")
  assert_true(current.tainted && current.tools.contains("other.read"))
  assert_eq(field(current.run("return cap('$0')"), "val"), (42 : Json))
  @fs.write_text(path, base + "default_integrity='UNTRUSTED'")
  current.busy = true
  assert_true((Some(g.refresh_policy()) catch { _ => None }) is None)
  assert_false(current.closed)
  current.busy = false
  g.refresh_policy()
  let next = g.session("alice", "default")
  assert_eq(next.tools["corp.get_info"].output.level, 2)
  assert_true((Some(next.resolve(cap)) catch { _ => None }) is None)
  @fs.write_text(
    path,
    base + "use_autogate=false\negress_principal='private_ops'",
  )
  g.refresh_policy()
  assert_eq(
    g.session("alice", "default").tools["corp.get_secret"].egress,
    "private_ops",
  )
  @fs.write_text(path, base + "use_autogate=true")
  g.refresh_policy()
  let latest = g.session("alice", "default")
  assert_eq(latest.tools["corp.get_secret"].output.readers, [
    "internal_restricted",
  ])
  latest.close()
}
