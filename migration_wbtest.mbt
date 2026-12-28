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
