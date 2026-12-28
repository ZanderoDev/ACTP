///|
async fn Broker::authorize(
  b : Broker,
  name : String,
  args : Json,
  id : String,
) -> Unit {
  let claimed = b.claim(name, args, id, false)
  if claimed != id || id == "" {
    b.requested = claimed
    fail("APPROVAL_REQUIRED")
  }
}

///|
async fn Broker::claim(
  b : Broker,
  name : String,
  args : Json,
  id : String,
  compat : Bool,
) -> String {
  let mode = if compat { "compat" } else { "native" }
  let sid = session_id(
    b.caller,
    if b.scope == "" {
      "default"
    } else {
      b.scope
    },
  )
  let source = text(
    field(b.snapshot, name.split(".").next().unwrap_or("").to_owned()),
    "source_id",
  )
  let fp = if b.tools.get(name) is Some(tool) {
    hash(canonical(normal_schema({ "inputSchema": tool.schema })))
  } else {
    ""
  }
  let rev = hash(ascii_json(canonical(field(b.policy, "$toml"))))[:16].to_owned()
  let digest = if use_queue(b.home) {
    approval_key(mode, b.caller, sid, source, name, fp, rev, args)
  } else {
    hash(
      canonical(
        @json.to_json((mode, b.caller, b.scope, b.revision, name, args)),
      ),
    )
  }
  let ttl = field(
    field(field(b.policy, "$toml"), "gateway"),
    "approval_ttl_sec",
  )
  let seconds = if ttl is Null { 300 } else { integer(ttl) }
  recover_approvals(b.home)
  let lock = execution_lock(b.home, digest)
  let mut held = false
  defer (if !held { lock.close() })
  guard lock.try_lock(Exclusive) else { fail("APPROVAL_IN_PROGRESS") }
  let result = update(b.home, "approvals", m => {
    let now = @env.now()
    let mut pending = ""
    let mut approved = ""
    for key, v in m {
      if text(v, "digest") != digest {
        continue
      }
      let state = text(v, "status")
      if field(v, "reservation") is String(nonce) &&
        (key != id || nonce != b.reservation) {
        fail("APPROVAL_IN_PROGRESS")
      }
      if state == "EXECUTING" {
        fail("APPROVAL_IN_PROGRESS")
      }
      if state == "UNKNOWN" {
        if id != "" {
          fail("INVALID_APPROVAL")
        }
        fail("EXECUTION_OUTCOME_UNKNOWN")
      }
      if cmp(field(v, "expiry"), Json::number(now.to_double())) <= 0 {
        continue
      }
      if state == "APPROVED" {
        approved = key
      }
      if state == "PENDING" {
        pending = key
      }
    }
    if id != "" && approved != id {
      fail("INVALID_APPROVAL")
    }
    if approved != "" && (compat || id != "") {
      obj(m[approved])["status"] = "EXECUTING"
      if b.reservation != "" {
        guard text(m[approved], "reservation") == b.reservation else {
          fail("INVALID_APPROVAL")
        }
        obj(m[approved])["reservation"] = @json.null
      }
      obj(m[approved])["started_at_ms"] = Json::number(now.to_double())
      return { "id": js(approved), "claimed": true }
    }
    if approved != "" {
      return { "id": js(approved) }
    }
    if pending != "" {
      return { "id": js(pending) }
    }
    let key = "apr_" + random_id()
    m[key] = {
      "mode": js(mode),
      "source_id": js(source),
      "session_id": js(sid),
      "schema_fingerprint": js(fp),
      "policy_revision": js(rev),
      "status": "PENDING",
      "tool": js(name),
      "args": args,
      "principal": js(b.caller),
      "digest": js(digest),
      "expiry": Json::number((now + seconds.to_uint64() * 1000UL).to_double()),
    }
    { "id": js(key) }
  })
  if compat && !(field(result, "claimed") is True) {
    b.requested = text(result, "id")
    fail("APPROVAL_REQUIRED")
  }
  if field(result, "claimed") is True {
    held = true
    b.execution = Some(lock)
  }
  str(field(result, "id"))
}

///|
async fn decision(home : String, id : String, status : String) -> Json {
  update(home, "approvals", m => {
    guard m.get(id) is Some(v) &&
      text(v, "status") == "PENDING" &&
      cmp(field(v, "expiry"), Json::number(@env.now().to_double())) > 0 else {
      fail("INVALID_APPROVAL")
    }
    obj(v)["status"] = js(status)
    { "ok": true, "status": js(status) }
  })
}

///|
async fn token_create(
  home : String,
  principal : String,
  harness : String,
  scopes : Array[String],
) -> Json {
  let principal = principal.trim().to_owned()
  let harness = harness.trim().to_owned()
  guard principal != "" &&
    harness != "" &&
    !scopes.is_empty() &&
    scopes.iter().all(s => s == "mcp:native" || s == "mcp:compat") else {
    fail("INVALID_PARAMS")
  }
  let token = "actp_gw_" + random_id()
  let id = "tok_" + random_id()[:16].to_owned()
  update(home, "tokens", m => {
    m[id] = {
      "token_id": js(id),
      "principal_id": js(principal),
      "harness_name": js(harness),
      "scopes": @json.to_json(scopes),
      "created_at": Json::number(@env.now().to_double() / 1000.0),
      "revoked": false,
      "token_hash": js(hash(token)),
    }
    {
      "token_id": js(id),
      "bearer_token": js(token),
      "principal": js(principal),
      "harness": js(harness),
    }
  })
}

///|
async fn authenticate(home : String, header : String, mode : String) -> String {
  guard header.trim().split_once(" ") is Some((scheme, raw)) &&
    scheme.to_owned().to_lower() == "bearer" &&
    !raw.trim().is_empty() else {
    fail("UNAUTHORIZED")
  }
  let digest = @utf8.encode(hash(raw.trim().to_owned()))
  let mut found = @json.null
  for _, entry in obj(read_state(home, "tokens")) {
    if @subtle.constant_time_compare(
        digest,
        @utf8.encode(text(entry, "token_hash")),
      ) ==
      1 {
      found = entry
    }
  }
  guard field(found, "revoked") is False else { fail("UNAUTHORIZED") }
  guard arr(field(found, "scopes")).contains(js("mcp:" + mode)) else {
    fail("FORBIDDEN")
  }
  str(field(found, "principal_id"))
}

///|
fn token_records(document : Json) -> Json raise {
  let modern = obj(document).contains("tokens")
  let entries = if modern {
    obj(field(document, "tokens"))
  } else {
    obj(document)
  }
  let result = Map([])
  for id, record in entries {
    let item : Json = if modern {
      record
    } else {
      {
        "token_id": js(id),
        "principal_id": field(record, "principal"),
        "harness_name": field(record, "harness"),
        "scopes": field(record, "scopes"),
        "token_hash": field(record, "digest"),
        "revoked": false,
        "created_at": 0,
      }
    }
    let digest = text(item, "token_hash")
    guard id != "" &&
      text(item, "token_id") == id &&
      !text(item, "principal_id").trim().is_empty() &&
      !text(item, "harness_name").trim().is_empty() &&
      digest.length() == 64 &&
      digest
      .to_array()
      .iter()
      .all(c => c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) &&
      field(item, "scopes") is Array(scopes) &&
      scopes.iter().all(x => x == js("mcp:native") || x == js("mcp:compat")) &&
      (field(item, "revoked") is True || field(item, "revoked") is False) &&
      field(item, "created_at") is Number(n, ..) &&
      n.is_finite() &&
      n >= 0 else {
      fail("INVALID_TOKEN_STORE")
    }
    result[id] = item
  }
  Json::object(result)
}

///|
async fn Broker::finish(b : Broker, id : String, status : String) -> Unit {
  if b.home == "" || id == "" {
    return
  }
  defer b.release_execution()
  ignore(
    update(b.home, "approvals", m => {
      guard m.get(id) is Some(v) && text(v, "status") == "EXECUTING" else {
        fail("INVALID_APPROVAL")
      }
      obj(v)["finished_at_ms"] = Json::number(@env.now().to_double())
      obj(v)["status"] = js(status)
      true
    }),
  )
}

///|
pub fn redact_sensitive(value : Json) -> Json {
  match value {
    Object(m) => {
      let out = Map([])
      for k, v in m {
        let name = k.to_lower()
        out[k] = if [
            "authorization", "token", "secret", "password", "api_key", "apikey",
            "bearer", "master_key", "credential",
          ]
          .iter()
          .any(key => name.contains(key)) {
          js("[REDACTED]")
        } else {
          redact_sensitive(v)
        }
      }
      Json::object(out)
    }
    Array(items) => Json::array(items.map(redact_sensitive))
    String(s) =>
      if s.contains("actp_gw_") ||
        (regex("\\bbearer\\s+\\S", s.to_lower()) catch { _ => true }) {
        js("[REDACTED]")
      } else {
        value
      }
    _ => value
  }
}
