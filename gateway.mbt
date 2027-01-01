///|
struct Gateway {
  home : String
  sessions : Map[String, Broker]
  mut loaded : Json?
  mut config_seen : Bool
}

///|
async fn Gateway::session(
  g : Gateway,
  caller : String,
  scope : String,
) -> Broker {
  guard scope != "" &&
    scope.trim().to_owned() == scope &&
    scope.char_length() <= 64 else {
    fail("INVALID_PARAMS")
  }
  let key = @json.to_json((caller, scope)).stringify()
  let now = @env.now()
  let expired = []
  let mut count = 0
  for k, b in g.sessions {
    if !b.busy && now >= b.last_use && now - b.last_use >= b.ttl.max(3600000UL) {
      expired.push(k)
      b.close()
    } else if b.caller == caller {
      count += 1
    }
  }
  for k in expired {
    g.sessions.remove(k)
  }
  guard count < 32 || g.sessions.contains(key) else { fail("SESSION_LIMIT") }
  let revision = hash(
    read_state(g.home, "bindings").stringify() + read_policy(g.home).stringify(),
  )
  if g.sessions.get(key) is Some(existing) && existing.revision == revision {
    existing.last_use = now
    return existing
  }
  let b = load_broker(g.home, caller, false)
  b.scope = scope
  errdefer b.close()
  if g.sessions.get(key) is Some(existing) && existing.policy == b.policy {
    guard !existing.busy else { fail("SESSION_BUSY") }
    existing.tools.clear()
    for name, t in b.tools {
      existing.tools[name] = t
    }
    existing.snapshot = b.snapshot
    existing.revision = b.revision
    b.close()
    existing.last_use = now
    return existing
  }

  b.restore()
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
        "serverInfo": { "name": "actp-gateway", "version": "1.2.4" },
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
        let read = t.risk == 0
        let risk = ["READ_ONLY", "LOW_WRITE", "HIGH_SINK"][t.risk]
        let summary = String::from_array(
          t.summary
          .to_array()
          .map(c => {
            if [0, 12, 13, 14, 15, 16, 17, 18].contains(category(c)) {
              ' '
            } else {
              c
            }
          }),
        )
        tools.push({
          "name": js(name),
          "inputSchema": t.schema,
          "description": js(
            "[UNTRUSTED] " +
            summary +
            " (risk=" +
            risk +
            ", compat per-call enforcement)",
          ),
          "annotations": {
            "readOnlyHint": Json::boolean(read),
            "destructiveHint": Json::boolean(!read),
            "idempotentHint": Json::boolean(read),
            "openWorldHint": true,
          },
        })
      }
      { "tools": Json::array(tools) }
    }
    "tools/call" => {
      let name = text(params, "name")
      if mode == "compat" {
        let broker = load_broker(g.home, caller, false)
        defer broker.close()
        guard broker.visible(name) else { fail("FORBIDDEN") }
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
        if !(field(args, "session_handle") is Null) {
          str(field(args, "session_handle"))
        } else {
          "default"
        },
      )
      match name {
        "actp.find" => mcp_result(b.discover(args))
        "actp.run" => {
          guard field(args, "plan") is String(plan) && !plan.trim().is_empty() else {
            fail("INVALID_PARAMS")
          }
          let result = b.run(
            str(field(args, "plan")),
            approval=text(args, "approval_id"),
          )
          if field(result, "code") is String(c) {
            obj(result)["code"] = js(wire_error(c))
          }
          if text(result, "code") == "APPROVAL_REQUIRED" {
            obj(result)["hint"] = "Approve the request, then retry the same plan with approval_id."
          }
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
pub async fn Gateway::rpc(
  g : Gateway,
  raw : String,
  caller : String,
  mode : String,
) -> Json {
  g.rpc_response(raw, caller, mode, None, None, None).1
}

///|
async fn Gateway::rpc_response(
  g : Gateway,
  raw : String,
  caller : String,
  mode : String,
  protocol : String?,
  header_method : String?,
  header_name : String?,
) -> (Int32, Json) {
  let req = request_json(raw) catch {
    _ => return (400, rpc_error(@json.null, -32700, "Parse error"))
  }
  if mode != "native" && mode != "compat" {
    return (400, rpc_error(@json.null, -32602, "Invalid gateway mode."))
  }
  let id = field(req, "id")
  if text(req, "jsonrpc") != "2.0" || !(field(req, "method") is String(_)) {
    return (400, rpc_error(@json.null, -32600, "Invalid JSON-RPC 2.0 request."))
  }
  match id {
    Null | String(_) => ()
    Number(n, ..) if n.is_finite() => ()
    _ => return (400, rpc_error(@json.null, -32600, "Invalid request id"))
  }
  let notice = !obj(req).contains("id")
  let params = field(req, "params")
  if !notice && obj(req).contains("params") && !(params is Object(_)) {
    return (400, rpc_error(id, -32602, "Expected object params"))
  }
  let verb = text(req, "method")
  let version_key = "io.modelcontextprotocol/protocolVersion"
  let meta_version = field(field(params, "_meta"), version_key)
  let versions = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]
  fn mismatch(message : String) -> (Int32, Json) {
    (
      400,
      if notice {
        @json.null
      } else {
        rpc_error(id, -32023, "HeaderMismatch: " + message)
      },
    )
  }
  fn unsupported(v : String) -> (Int32, Json) raise {
    if notice {
      return (400, @json.null)
    }
    let err = rpc_error(id, -32022, "Unsupported protocol version")
    obj(field(err, "error"))["data"] = {
      "supported": @json.to_json(versions),
      "requested": js(v),
    }
    (400, err)
  }
  if protocol is Some(v) {
    if !versions.contains(v) {
      return unsupported(v)
    }
    if !(meta_version is Null) && meta_version != js(v) {
      return mismatch(
        "MCP-Protocol-Version header does not match _meta protocolVersion.",
      )
    }
  }
  let ver = match meta_version {
    Null => protocol.unwrap_or(versions[0])
    String(v) => v
    _ => meta_version.stringify()
  }
  if !versions.contains(ver) {
    return unsupported(ver)
  }
  if header_method is Some(m) && m != verb {
    return mismatch("Mcp-Method does not match JSON-RPC method.")
  }
  if header_name is Some(n) && verb == "tools/call" && n != text(params, "name") {
    return mismatch("Mcp-Name does not match params.name.")
  }
  if notice {
    return (202, @json.null)
  }
  if verb == "tools/call" {
    if text(params, "name").trim().is_empty() {
      return (
        400,
        rpc_error(
          id, -32602, "Invalid params: 'name' must be a non-empty string.",
        ),
      )
    }
    if params is Object(m) &&
      m.contains("arguments") &&
      !(field(params, "arguments") is Object(_)) {
      return (
        400,
        rpc_error(id, -32602, "Invalid params: 'arguments' must be an object."),
      )
    }
    if !(params is Object(_)) {
      return (400, rpc_error(id, -32602, "Expected object params"))
    }
    if !obj(params).contains("arguments") {
      obj(params)["arguments"] = Json::empty_object()
    }
  }
  try {
    if verb == "tools/call" || verb == "tools/list" {
      g.refresh_policy() catch {
        _ =>
          return (
            503,
            rpc_error(
              id, -32603, "Invalid gateway policy. Tool access suspended.",
            ),
          )
      }
    }
    let result = g.dispatch(req, caller, mode) catch {
      Fault(code) if verb == "tools/call" => {
        let err : Json = {
          "ok": false,
          "code": js(wire_error(code)),
          "error": js(wire_error(code)),
        }
        (
          {
            "isError": true,
            "content": [{ "type": "text", "text": js(err.stringify()) }],
          } : Json)
      }
      e => raise e
    }
    let metadata = match field(result, "_meta") {
      Object(m) => m.copy()
      _ => Map([])
    }
    metadata[version_key] = js(
      if verb == "initialize" {
        text(result, "protocolVersion")
      } else {
        ver
      },
    )
    metadata["io.modelcontextprotocol/serverInfo"] = {
      "name": "actp-gateway",
      "version": "1.2.4",
    }
    obj(result)["_meta"] = Json::object(metadata)
    (200, { "jsonrpc": "2.0", "id": id, "result": result })
  } catch {
    Fault("METHOD_NOT_FOUND") =>
      (404, rpc_error(id, -32601, "Method not found: " + verb))
    Fault(code) => (200, rpc_error(id, -32602, code))
    _ => (200, rpc_error(id, -32603, "Gateway error"))
  }
}

///|
pub async fn Gateway::stdio(
  g : Gateway,
  caller : String,
  mode : String,
) -> Unit {
  let demo_broker = if mode == "plan" {
    Some(load_broker(g.home, caller, true))
  } else {
    None
  }
  while @stdio.stdin.read_until(b"\n") is Some(bytes) {
    let line = @utf8.decode(bytes) catch {
      _ => {
        @stdio.stdout.text.write_string(
          rpc_error(@json.null, -32700, "Parse error").stringify() + "\n",
        )
        continue
      }
    }
    if line.trim().is_empty() {
      continue
    }
    let result = if line.length() > 1048576 {
      rpc_error(@json.null, -32600, "Request too large")
    } else if demo_broker is Some(b) {
      try {
        let req = parse_json(line)
        check_request_depth(req, 0)
        b.run(str(field(req, "plan")), approval=text(req, "approval_id"))
      } catch {
        Fault("INVALID_JSON") => { "ok": false, "code": "INVALID_JSON" }
        Fault(_) => { "ok": false, "code": "INVALID_PARAMS" }
        _ => { "ok": false, "code": "INVALID_JSON" }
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
async fn respond(
  conn : @http.ServerConnection,
  code : Int32,
  v : Json,
  sse~ : Bool = false,
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers[@http.CaseInsensitiveString("Content-Type")] = "application/json"
  if sse && !(v is Null) {
    headers[@http.CaseInsensitiveString("Content-Type")] = "text/event-stream; charset=utf-8"
    headers[@http.CaseInsensitiveString("Cache-Control")] = "no-cache"
  }
  if code >= 400 {
    headers[@http.CaseInsensitiveString("Connection")] = "close"
  }
  if code == 405 {
    headers[@http.CaseInsensitiveString("Allow")] = "POST"
  }
  if code == 401 {
    headers[@http.CaseInsensitiveString("WWW-Authenticate")] = "Bearer realm=\"actp-gateway\""
  }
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
    conn.text.write_string(response_text(v, sse))
  }
  conn.end_response()
  if code >= 400 {
    conn.close()
  }
}

///|
async fn Gateway::serve(
  g : Gateway,
  host : String,
  port : String,
  strict_protocol~ : Bool = true,
) -> Unit {
  let server = @http.Server(@socket.Addr::parse(host + ":" + port))
  defer server.close()
  @stdio.stderr.text.write_string(
    "Listening on http://" + server.local_addr().to_string() + "\n",
  )
  server.run_forever(
    async fn(req, conn) {
      let origin = @http.CaseInsensitiveString("Origin")
      let authority = req.headers
        .get(@http.CaseInsensitiveString("Host"))
        .unwrap_or("")
      let length = req.headers
        .get(@http.CaseInsensitiveString("Content-Length"))
        .unwrap_or("0")
      if (
          (
            req.meth != Post ||
            req.headers.contains(@http.CaseInsensitiveString("Content-Length"))
          ) &&
          req.headers.contains(@http.CaseInsensitiveString("Transfer-Encoding"))
        ) ||
        ((req.meth == Get || req.meth == Delete) && length != "0") {
        return respond(conn, 400, @json.null)
      }
      if !loopback_authority(authority) ||
        (req.headers.get(origin) is Some(value) && !loopback_origin(value)) {
        return respond(
          conn,
          403,
          if req.meth == Head {
            @json.null
          } else {
            { "error": "Forbidden" }
          },
        )
      }
      if req.path == "/health" && req.meth == Get {
        return respond(conn, 200, {
          "ok": true,
          "status": "ok",
          "service": "actp-gateway",
          "mcp_version": "2026-07-28",
          "endpoints": ["/mcp", "/mcp/compat"],
        })
      }
      if req.meth != Post && (req.path == "/mcp" || req.path == "/mcp/compat") {
        return respond(conn, 405, @json.null)
      }
      if req.meth != Post || (req.path != "/mcp" && req.path != "/mcp/compat") {
        return respond(conn, 404, { "error": "Not found" })
      }
      let mode = if req.path == "/mcp" { "native" } else { "compat" }
      let auth = req.headers
        .get(@http.CaseInsensitiveString("Authorization"))
        .unwrap_or("")
      let caller = authenticate(g.home, auth, mode) catch {
        Fault("FORBIDDEN") =>
          return respond(conn, 403, { "error": "Forbidden" })
        _ => return respond(conn, 401, { "error": "Unauthorized" })
      }
      if strict_protocol &&
        req.headers
        .get(@http.CaseInsensitiveString("MCP-Protocol-Version"))
        .unwrap_or("") ==
        "" {
        return respond(conn, 400, missing_version())
      }
      let buf = Buffer()
      while conn.read() is Some(chunk) {
        if buf.length() + chunk.length() > 2097152 {
          return respond(
            conn,
            413,
            rpc_error(@json.null, -32700, "Invalid body size."),
          )
        }
        buf.write_bytesview(chunk)
      }
      let raw = @utf8.decode(buf.to_bytes()) catch {
        _ =>
          return respond(
            conn,
            400,
            rpc_error(@json.null, -32700, "Parse error"),
          )
      }
      let (status, reply) = g.rpc_response(
        raw,
        caller,
        mode,
        req.headers.get(@http.CaseInsensitiveString("MCP-Protocol-Version")),
        req.headers.get(@http.CaseInsensitiveString("Mcp-Method")),
        req.headers.get(@http.CaseInsensitiveString("Mcp-Name")),
      )
      respond(
        conn,
        status,
        reply,
        sse=wants_sse(
          req.headers.get(@http.CaseInsensitiveString("Accept")).unwrap_or(""),
        ),
      )
    },
    allow_failure=true,
    max_connections=64,
  )
}

///|
fn loopback_authority(raw : String) -> Bool {
  let value = raw.trim().to_owned().to_lower()
  for host in ["localhost", "127.0.0.1", "[::1]"] {
    if value == host {
      return true
    }
    if value.has_prefix(host + ":") {
      let suffix = value[host.length() + 1:]
      if suffix.is_empty() || suffix.length() > 5 {
        return false
      }
      let mut port = 0
      for c in suffix {
        if !c.is_ascii_digit() {
          return false
        }
        port = port * 10 + c.to_int() - 48
      }
      return port > 0 && port <= 65535
    }
  }
  false
}

///|
fn loopback_origin(value : String) -> Bool {
  guard value.trim().split_once("://") is Some((scheme, authority)) &&
    (scheme == "http" || scheme == "https") &&
    authority.trim() == authority else {
    return false
  }
  loopback_authority(authority.to_owned())
}

///|
fn request_json(raw : String) -> Json raise {
  let v = parse_json(raw)
  check_request_depth(v, 0)
  v
}

///|
fn check_request_depth(v : Json, depth : Int32) -> Unit raise {
  if depth > 512 {
    fail("INVALID_JSON")
  }
  match v {
    Number(_, ..) if !valid_number(v) => fail("INVALID_JSON")
    Array(a) =>
      for e in a {
        check_request_depth(e, depth + 1)
      }
    Object(o) =>
      for _, e in o {
        check_request_depth(e, depth + 1)
      }
    _ => ()
  }
}

///|
fn wire_error(code : String) -> String {
  if code == "VALUE_GUARD_FAILED" {
    "VALUE_GUARD_VIOLATION"
  } else {
    code
  }
}

///|
pub async fn Gateway::refresh_policy(g : Gateway) -> Unit {
  let present = @fs.exists(g.home + "/policies.toml") ||
    @fs.exists(g.home + "/policy.json")
  guard !g.config_seen || present else { fail("INVALID_POLICY") }
  if present {
    g.config_seen = true
  }
  let current = read_policy(g.home)
  fn persistent(policy : Json) -> Bool {
    text(field(field(policy, "$toml"), "gateway"), "cas_mode") == "persistent"
  }
  if g.loaded is Some(old) && current != old {
    guard persistent(old) == persistent(current) else { fail("INVALID_POLICY") }
    for _, b in g.sessions {
      guard !b.busy else { fail("SESSION_BUSY") }
    }
    for _, b in g.sessions {
      b.close()
    }
    g.sessions.clear()
  }
  g.loaded = Some(current)
}

///|
fn wants_sse(accept : String) -> Bool {
  let lower = accept.to_lower()
  lower.contains("text/event-stream") && !lower.contains("application/json")
}

///|
fn response_text(value : Json, sse : Bool) -> String {
  if sse {
    "event: message\ndata: " + value.stringify() + "\n\n"
  } else {
    value.stringify()
  }
}

///|
fn missing_version() -> Json raise {
  let err = rpc_error(
    @json.null, -32600, "Missing required MCP-Protocol-Version header.",
  )
  obj(field(err, "error"))["data"] = {
    "supported": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
  }
  err
}
