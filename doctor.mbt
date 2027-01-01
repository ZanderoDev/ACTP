///|
pub async fn doctor(home : String, caller : String, init : Bool) -> Json {
  let checks : Array[Json] = []
  let mut ok = true
  fn report(name : String, passed : Bool, detail : String) -> Unit {
    checks.push({
      "check": js(name),
      "ok": Json::boolean(passed),
      "detail": js(detail),
    })
    ok = ok && passed
  }
  if init {
    check_output(home)
    @fs.mkdir(home, permission=0o700, recursive=true, allow_existing=true)
    guard @fs.kind(home, follow_symlink=false) == Directory else {
      fail("INVALID_PATH")
    }
    if !@fs.exists(home + "/policy.json") &&
      !@fs.exists(home + "/policies.toml") {
      let defaults =
        #|[gateway]
        #|host = "127.0.0.1"
        #|port = 1400
        #|cas_mode = "ephemeral"
        #|cas_ttl_sec = 3600
        #|approval_ttl_sec = 300
        #|
        #|[defaults]
        #|mcp_default_risk = "HIGH_SINK"
        #|use_autogate = true
        #|default_integrity = "UNTRUSTED"
        #|egress_principal = "internal_ops"
      @fs.write_text(
        home + "/policies.toml",
        defaults + "\n",
        permission=0o600,
        create_mode=CreateNew,
      )
    }
    for table in ["tokens", "bindings", "approvals"] {
      if !@fs.exists(home + "/" + table + ".json") {
        ignore(update(home, table, _ => true))
      }
    }
  }
  let exists = @fs.exists(home) &&
    @fs.kind(home, follow_symlink=false) == Directory
  report("home_dir", exists && owned_mode(c_path(home)) == 0o40700, home)
  for name in ["policies.lock", "tokens.lock", "master.lock", "state.lock"] {
    let mode = owned_mode(c_path(home + "/" + name))
    if mode != -1 {
      report(name + "_permissions", mode == 0o100600, name)
    }
  }
  try {
    let records = obj(read_state(home, "tokens"))
    let active = records
      .values()
      .filter(v => field(v, "revoked") is False)
      .count()
    report("tokens_configured", true, "active_tokens=" + active.to_string())
  } catch {
    _ => report("tokens_configured", false, "Invalid token store")
  }
  let mut count = 0
  try {
    let policy = read_policy(home)
    if text(field(field(policy, "$toml"), "gateway"), "cas_mode") ==
      "persistent" {
      let path = home + "/cas.db"
      let mode = owned_mode(c_path(path))
      report("cas.db_permissions", mode == 0o100600, path)
      let healthy = try {
        let db = database(path, false)
        defer db.close()
        db.query("PRAGMA integrity_check") == ["ok"] &&
        db.query(
          "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('cas_objects','cas_meta')",
        ) ==
        ["2"]
      } catch {
        _ => false
      }
      report("cas_db_integrity", healthy, path)
    }
    let host = text(
      field(field(policy, "$toml"), "gateway"),
      "host",
      fallback="127.0.0.1",
    )
    report(
      "policies_toml_valid",
      true,
      "policy_revision=" + hash(canonical(policy)),
    )
    report(
      "loopback_bind_default",
      ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host.to_lower()),
      host,
    )
    let b = load_broker(home, caller, false)
    defer b.close()
    count = b.tools.length()
    let approvals = obj(read_state(home, "approvals"))
    if owned_mode(c_path(home + "/registry.db")) != -1 {
      let db = database(home + "/registry.db", false)
      defer db.close()
      guard db.query("PRAGMA integrity_check") == ["ok"] else {
        fail("INVALID_REGISTRY")
      }
    }
    let executing = approvals
      .values()
      .filter(v => text(v, "status") == "EXECUTING")
      .count()
    let unknown = approvals
      .values()
      .filter(v => text(v, "status") == "UNKNOWN")
      .count()
    report(
      "registry_integrity",
      true,
      "tools=" +
      count.to_string() +
      ", executing=" +
      executing.to_string() +
      ", unknown_executions=" +
      unknown.to_string(),
    )
  } catch {
    _ => report("policy_or_registry", false, "Invalid policy or registry")
  }
  {
    "ok": Json::boolean(ok),
    "home_dir": js(home),
    "home": js(home),
    "checks": Json::array(checks),
    "initialized": Json::boolean(exists),
    "tools": @json.to_json(count),
  }
}
