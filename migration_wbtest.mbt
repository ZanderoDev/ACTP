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
