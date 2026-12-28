///|
async fn Broker::authorize(
  b : Broker,
  name : String,
  args : Json,
  id : String,
) -> Unit {
  let digest = hash(
    @json.to_json((b.caller, b.scope, b.revision, name, args)).stringify(),
  )
  if id == "" {
    let key = "apr_" + random_id()
    ignore(
      update(b.home, "approvals", m => {
        m[key] = {
          "status": "PENDING",
          "tool": js(name),
          "args": args,
          "principal": js(b.caller),
          "digest": js(digest),
          "expiry": Json::number((@env.now() + 300000UL).to_double()),
        }
        true
      }),
    )
    b.requested = key
    fail("APPROVAL_REQUIRED")
  }
  ignore(
    update(b.home, "approvals", m => {
      guard m.get(id) is Some(v) &&
        text(v, "status") == "APPROVED" &&
        text(v, "digest") == digest &&
        cmp(field(v, "expiry"), Json::number(@env.now().to_double())) > 0 else {
        fail("INVALID_APPROVAL")
      }
      obj(v)["status"] = "EXECUTING"
      true
    }),
  )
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
  ignore(
    update(b.home, "approvals", m => {
      guard m.get(id) is Some(v) && text(v, "status") == "EXECUTING" else {
        fail("INVALID_APPROVAL")
      }
      obj(v)["status"] = js(status)
      true
    }),
  )
}
