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
  let digest = hash(
    canonical(@json.to_json((mode, b.caller, b.scope, b.revision, name, args))),
  )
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
  guard principal != "" &&
    harness != "" &&
    !scopes.is_empty() &&
    scopes.iter().all(s => s == "mcp:native" || s == "mcp:compat") else {
    fail("INVALID_PARAMS")
  }
  let token = "actp_" + random_id()
  let id = "tok_" + random_id()[:16].to_owned()
  update(home, "tokens", m => {
    m[id] = {
      "principal": js(principal),
      "harness": js(harness),
      "scopes": @json.to_json(scopes),
      "digest": js(hash(token)),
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
  guard header.has_prefix("Bearer ") else { fail("UNAUTHORIZED") }
  let digest = hash(header[7:].to_owned())
  for _, entry in obj(read_state(home, "tokens")) {
    if @subtle.constant_time_compare(
        @utf8.encode(digest),
        @utf8.encode(text(entry, "digest")),
      ) ==
      1 &&
      arr(field(entry, "scopes")).contains(js("mcp:" + mode)) {
      return str(field(entry, "principal"))
    }
  }
  fail("UNAUTHORIZED")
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
