///|
priv struct Gateway {
  home : String
  sessions : Map[String, Broker]
}

///|
async fn Gateway::session(
  g : Gateway,
  caller : String,
  scope : String,
) -> Broker {
  guard scope != "" && scope.trim().to_owned() == scope && scope.length() <= 64 else {
    fail("INVALID_PARAMS")
  }
  let key = @json.to_json((caller, scope)).stringify()
  let revision = hash(
    read_state(g.home, "bindings").stringify() + read_policy(g.home).stringify(),
  )
  if g.sessions.get(key) is Some(existing) && existing.revision == revision {
    return existing
  }
  let b = load_broker(g.home, caller, false)
  b.scope = scope
  errdefer b.close()
  b.restore()
  if g.sessions.get(key) is Some(existing) && existing.revision == b.revision {
    return existing
  }
  guard g.sessions.length() < 64 || g.sessions.contains(key) else {
    fail("SESSION_LIMIT")
  }
  if g.sessions.get(key) is Some(old) {
    guard !old.busy else { fail("SESSION_BUSY") }
    old.close()
  }
  g.sessions[key] = b
  b
}

///|
fn mcp_result(v : Json) -> Json {
  {
    "content": [{ "type": "text", "text": js(v.stringify()) }],
    "structuredContent": v,
    "isError": @json.to_json(field(v, "ok") is False),
  }
}

///|
async fn Gateway::dispatch(
  g : Gateway,
  req : Json,
  caller : String,
  mode : String,
) -> Json {
  let params = field(req, "params")
  let args = field(params, "arguments")
  match text(req, "method") {
    "initialize" | "server/discover" => {
      let versions = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]
      let requested = text(params, "protocolVersion")
      let modern = text(req, "method") == "server/discover"
      let version = if modern {
        versions[0]
      } else if versions.contains(requested) {
        requested
      } else {
        versions[1]
      }
      let reply : Json = {
        "protocolVersion": js(version),
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": "actp-gateway", "version": "0.1.0" },
      }
      if modern {
        obj(reply)["supportedVersions"] = @json.to_json(versions)
        obj(reply)["mode"] = js(mode)
      }
      reply
    }
    "ping" => Json::empty_object()
    "tools/list" => {
      if mode == "native" {
        return { "tools": definitions() }
      }
      let b = load_broker(g.home, caller, false)
      defer b.close()
      let tools : Array[Json] = []
      for name, t in b.tools {
        tools.push({ "name": js(name), "inputSchema": t.schema })
      }
      { "tools": Json::array(tools) }
    }
    "tools/call" => {
      let name = text(params, "name")
      if mode == "compat" {
        let broker = load_broker(g.home, caller, false)
        defer broker.close()
        return broker.compat(
          name,
          if obj(params).contains("arguments") {
            args
          } else {
            Json::empty_object()
          },
        )
      }
      let b = g.session(
        caller,
        if obj(args).contains("session_handle") {
          str(field(args, "session_handle"))
        } else {
          "default"
        },
      )
      match name {
        "actp.find" => mcp_result(b.discover(args))
        "actp.run" => {
          let result = b.run(
            str(field(args, "plan")),
            approval=text(args, "approval_id"),
          )
          obj(result)["session_handle"] = js(b.scope)
          mcp_result(result)
        }
        _ => fail("UNKNOWN_TOOL")
      }
    }
    _ => fail("METHOD_NOT_FOUND")
  }
}

///|
fn rpc_error(id : Json, code : Int32, msg : String) -> Json {
  {
    "jsonrpc": "2.0",
    "id": id,
    "error": { "code": @json.to_json(code), "message": js(msg) },
  }
}

///|
async fn Gateway::rpc(
  g : Gateway,
  raw : String,
  caller : String,
  mode : String,
) -> Json {
  let req = parse_json(raw) catch {
    _ => return rpc_error(@json.null, -32700, "Parse error")
  }
  let id = field(req, "id")
  if text(req, "jsonrpc") != "2.0" || !(field(req, "method") is String(_)) {
    return rpc_error(id, -32600, "Invalid Request")
  }
  if id is Null {
    return @json.null
  }
  try {
    let result = g.dispatch(req, caller, mode)
    { "jsonrpc": "2.0", "id": id, "result": result }
  } catch {
    Fault("METHOD_NOT_FOUND") => rpc_error(id, -32601, "Method not found")
    Fault(code) => rpc_error(id, -32602, code)
    _ => rpc_error(id, -32603, "Internal error")
  }
}

///|
async fn Gateway::stdio(g : Gateway, caller : String, mode : String) -> Unit {
  let demo_broker = if mode == "plan" {
    Some(load_broker(g.home, caller, true))
  } else {
    None
  }
  while @stdio.stdin.text.read_line() is Some(line) {
    let result = if line.length() > 1048576 {
      rpc_error(@json.null, -32600, "Request too large")
    } else if demo_broker is Some(b) {
      try {
        let req = parse_json(line)
        b.run(str(field(req, "plan")), approval=text(req, "approval_id"))
      } catch {
        _ => { "ok": false, "code": "INVALID_PARAMS" }
      }
    } else {
      g.rpc(line, caller, mode)
    }
    if !(result is Null) {
      @stdio.stdout.text.write_string(result.stringify() + "\n")
    }
  }
}

///|
async fn respond(conn : @http.ServerConnection, code : Int32, v : Json) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers[@http.CaseInsensitiveString("Content-Type")] = "application/json"
  conn.send_response(
    code,
    if code < 300 {
      "OK"
    } else {
      "Error"
    },
    extra_headers=headers,
  )
  if !(v is Null) {
    conn.text.write_string(v.stringify())
  }
  conn.end_response()
}

///|
async fn Gateway::serve(g : Gateway, port : String) -> Unit {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:" + port))
  defer server.close()
  @stdio.stderr.text.write_string(
    "Listening on http://" + server.local_addr().to_string() + "\n",
  )
  server.run_forever(
    async fn(req, conn) {
      let origin = @http.CaseInsensitiveString("Origin")
      if req.headers.contains(origin) {
        return respond(conn, 403, { "error": "Forbidden" })
      }
      if req.path == "/health" && req.meth == Get {
        return respond(conn, 200, { "ok": true })
      }
      if req.meth != Post || (req.path != "/mcp" && req.path != "/mcp/compat") {
        return respond(conn, 404, { "error": "Not found" })
      }
      let mode = if req.path == "/mcp" { "native" } else { "compat" }
      let auth = req.headers
        .get(@http.CaseInsensitiveString("Authorization"))
        .unwrap_or("")
      let caller = authenticate(g.home, auth, mode) catch {
        _ => return respond(conn, 401, { "error": "Unauthorized" })
      }
      let buf = Buffer()
      while conn.read() is Some(chunk) {
        if buf.length() + chunk.length() > 1048576 {
          conn.close()
          return
        }
        buf.write_bytesview(chunk)
      }
      let reply = g.rpc(@utf8.decode(buf.to_bytes()), caller, mode)
      respond(conn, if reply is Null { 202 } else { 200 }, reply)
    },
    allow_failure=true,
    max_connections=64,
  )
}
