///|
fn js(s : String) -> Json {
  Json::string(s)
}

///|
fn text(v : Json, k : String, fallback~ : String = "") -> String {
  match field(v, k) {
    String(s) => s
    _ => fallback
  }
}

///|
fn request(id : Int32, operation : String, params : Json) -> Json {
  let r : Json = { "jsonrpc": "2.0", "method": js(operation), "params": params }
  if r is Object(m) && id > 0 {
    m["id"] = @json.to_json(id)
  }
  r
}

///|
fn rpc_value(v : Json, id : Int32) -> Json raise {
  guard field(v, "id") == @json.to_json(id) &&
    field(v, "error") is Null &&
    !(field(v, "result") is Null) else {
    fail("UPSTREAM_ERROR")
  }
  field(v, "result")
}

///|
async fn conversation(
  send : async (Int32, String, Json) -> Json,
  operation : String,
  params : Json,
  stateless~ : Bool = false,
) -> Json {
  let meta : Json = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {
      "name": "actp-gateway",
      "version": "0.1.0",
    },
    "io.modelcontextprotocol/clientCapabilities": Json::empty_object(),
  }
  let probe = if stateless {
    send(1, "tools/list", { "_meta": meta }) catch {
      Fault("HTTP_ERROR") | Fault("UPSTREAM_ERROR") => @json.null
      e => raise e
    }
  } else {
    @json.null
  }
  let modern = field(probe, "tools") is Array(_)
  let first = if modern {
    probe
  } else {
    let init = send(1, "initialize", {
      "protocolVersion": "2025-11-25",
      "capabilities": Json::empty_object(),
      "clientInfo": { "name": "actp", "version": "0.1.0" },
    })
    guard (!stateless && field(init, "protocolVersion") is Null) ||
      ["2025-11-25", "2025-06-18", "2025-03-26", "2026-07-28"].contains(
        text(init, "protocolVersion"),
      ) else {
      fail("INITIALIZE_FAILED")
    }
    ignore(send(0, "notifications/initialized", Json::empty_object()))
    send(2, "tools/list", Json::empty_object())
  }
  let pinned = field(params, "$pinned")
  let tools = arr(field(first, "tools")).copy()
  let mut cursor = text(first, "nextCursor")
  let mut i = if modern { 2 } else { 3 }
  let seen = Map([])
  while cursor != "" {
    guard i < 67 && tools.length() < 4096 else { fail("BUDGET_EXCEEDED") }
    guard !seen.contains(cursor) else { fail("UPSTREAM_ERROR") }
    seen[cursor] = true
    let request_params : Json = { "cursor": js(cursor) }
    if modern {
      obj(request_params)["_meta"] = meta
    }
    let page = send(i, "tools/list", request_params)
    tools.append(arr(field(page, "tools")))
    cursor = text(page, "nextCursor")
    i += 1
  }
  guard tools.length() <= 4096 else { fail("BUDGET_EXCEEDED") }
  if !(pinned is Null) {
    let matches = tools.filter(t => text(t, "name") == text(pinned, "name"))
    guard matches.length() == 1 && pin_matches(matches[0], pinned) else {
      fail("SCHEMA_DRIFT")
    }
    let call : Json = {
      "name": field(pinned, "name"),
      "arguments": field(params, "arguments"),
    }
    if modern {
      obj(call)["_meta"] = meta
    }
    return send(i, operation, call)
  }
  { "tools": Json::array(tools) }
}

///|
async fn remote(url : String, operation : String, params : Json) -> Json {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers[@http.CaseInsensitiveString("Accept")] = "application/json, text/event-stream"
  conversation(
    async fn(id, op, data) {
      headers[@http.CaseInsensitiveString("Content-Type")] = "application/json"
      if id == 1 {
        headers.remove(@http.CaseInsensitiveString("Mcp-Session-Id"))
        headers[@http.CaseInsensitiveString("MCP-Protocol-Version")] = if op ==
          "initialize" {
          "2025-11-25"
        } else {
          "2026-07-28"
        }
      }
      let conn = @http.post_stream(url, headers~)
      defer conn.close()
      conn.text.write_string(request(id, op, data).stringify())
      let head = conn.end_request()
      guard head.code >= 200 && head.code < 300 else { fail("HTTP_ERROR") }
      let key = @http.CaseInsensitiveString("Mcp-Session-Id")
      if head.headers.get(key) is Some(value) {
        headers[key] = value
      }
      if id == 0 {
        return @json.null
      }
      let stream = head.headers
        .get(@http.CaseInsensitiveString("Content-Type"))
        .unwrap_or("")
        .contains("text/event-stream")
      let mut buf = Buffer()
      let mut result = @json.null
      let mut start = 0
      let mut total = 0
      let parts = []
      while conn.read() is Some(chunk) {
        total += chunk.length()
        guard total <= 4194304 else { fail("BUDGET_EXCEEDED") }
        if !stream {
          buf.write_bytesview(chunk)
          continue
        }
        for i, byte in chunk {
          if byte == 10 {
            buf.write_bytesview(chunk[start:i])
            let line = @utf8.decode(buf.to_bytes())
              .trim_end(chars="\r")
              .to_owned()
            buf = Buffer()
            start = i + 1
            if line.has_prefix("data:") {
              parts.push(line[5:].trim().to_owned())
            }
            if line == "" && !parts.is_empty() {
              let msg = parse_json(parts.join("\n"))
              parts.clear()
              if field(msg, "id") == @json.to_json(id) {
                result = msg
                break
              }
            }
          }
        }
        if !(result is Null) {
          break
        }
        buf.write_bytesview(chunk[start:])
        start = 0
      }
      if !stream {
        result = parse_json(@utf8.decode(buf.to_bytes()))
      }
      let value = rpc_value(result, id)
      if op == "initialize" {
        headers[@http.CaseInsensitiveString("MCP-Protocol-Version")] = str(
          field(value, "protocolVersion"),
        )
      }
      value
    },
    operation,
    params,
    stateless=true,
  )
}

///|
async fn local_rpc(
  cmd : Array[String],
  operation : String,
  params : Json,
) -> Json {
  guard !cmd.is_empty() else { fail("INVALID_COMMAND") }
  let mut result = @json.null
  @async.with_task_group(async fn(group) {
    let (input, tx) = @process.write_to_process()
    let mut handed = false
    errdefer (if !handed { input.close() })
    defer tx.close()
    let (rx, output) = @process.read_from_process()
    errdefer (if !handed { output.close() })
    defer rx.close()
    let child = @process.spawn(
      group,
      cmd[0],
      cmd[1:],
      stdin=Shared(input),
      stdout=Shared(output),
      stderr=Discard,
      accepted_exit_code=fn(_) { true },
    )
    defer child.cancel()
    handed = true
    input.close()
    output.close()
    result = conversation(
      async fn(id, op, data) {
        tx.text.write_string(request(id, op, data).stringify() + "\n")
        if id == 0 {
          return @json.null
        }
        for _ in 0..<128 {
          guard rx.text.read_line() is Some(line) && line.length() <= 4194304 else {
            fail("UPSTREAM_CLOSED")
          }
          let reply = parse_json(line)
          if field(reply, "method") is String(peer_method) {
            if !(field(reply, "id") is Null) {
              let peer : Json = { "jsonrpc": "2.0", "id": field(reply, "id") }
              if peer_method == "ping" {
                obj(peer)["result"] = Json::empty_object()
              } else {
                obj(peer)["error"] = {
                  "code": -32601,
                  "message": "Method not found",
                }
              }
              tx.text.write_string(peer.stringify() + "\n")
            }
            continue
          }
          if field(reply, "id") == @json.to_json(id) {
            return rpc_value(reply, id)
          }
        }
        fail("UPSTREAM_ERROR")
      },
      operation,
      params,
    )
  })
  result
}

///|
async fn upstream(target : Json, operation : String, params : Json) -> Json {
  @async.with_timeout(15000, async fn() {
    match target {
      String(url) if url.has_prefix("https://") ||
        url.has_prefix("http://127.0.0.1:") ||
        url.has_prefix("http://localhost:") => remote(url, operation, params)
      Array(a) => local_rpc(a.map(x => str(x)), operation, params)
      _ => fail("INVALID_TARGET")
    }
  })
}

///|
async fn invoke_bound(target : Json, tool : Json, args : Json) -> Json {
  let params : Json = { "name": field(tool, "name"), "arguments": args }
  obj(params)["$pinned"] = tool
  upstream(target, "tools/call", params)
}

///|
fn normal_schema(tool : Json) -> Json raise {
  let schema = if field(tool, "inputSchema") is Null {
    parse_json("{\"type\":\"object\"}")
  } else {
    parse_json(field(tool, "inputSchema").stringify())
  }
  ignore(obj(schema).get_or_init("properties", () => Json::empty_object()))
  schema
}

///|
fn pin_matches(fresh : Json, pinned : Json) -> Bool raise {
  if field(pinned, "$legacy_risk") is String(risk) {
    let (inferred, restricted) = infer_risk(text(fresh, "name"), fresh)
    let ifc = field(pinned, "$legacy_ifc")
    let readers : Json = if restricted {
      ["internal_restricted"]
    } else {
      ["*"]
    }
    return inferred == risk &&
      text(fresh, "description") == text(pinned, "description") &&
      canonical(normal_schema(fresh)) == canonical(normal_schema(pinned)) &&
      (
        ifc is Null ||
        (
          field(ifc, "output_readers") == readers &&
          text(ifc, "egress_principal") == "EXTERNAL_UNVERIFIED"
        )
      )
  }
  if field(fresh, "inputSchema") is Null &&
    field(pinned, "inputSchema") is Object(_) {
    let copy = obj(fresh).copy()
    copy["inputSchema"] = normal_schema(fresh)
    return canonical(Json::object(copy)) == canonical(pinned)
  }
  canonical(fresh) == canonical(pinned)
}
