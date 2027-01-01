///|
extern "C" fn unix_socket() -> Int32 = "actp_sock"

///|
#borrow(path)
extern "C" fn unix_bind(fd : Int32, path : Bytes) -> Int32 = "actp_bind"

///|
extern "C" fn unix_accept(fd : Int32) -> Int32 = "actp_accept"

///|
extern "C" fn as_fd(fd : Int32) -> @types.Fd = "actp_as_fd"

///|
extern "C" fn unix_listen(fd : Int32, n : Int32) -> Int32 = "listen"

///|
extern "C" fn fd_close(fd : Int32) -> Int32 = "close"

///|
#borrow(path)
extern "C" fn owned_mode(path : Bytes) -> Int32 = "actp_mode"

///|
#borrow(path)
extern "C" fn inode(path : Bytes) -> UInt64 = "actp_inode"

///|
#borrow(path)
extern "C" fn unlink_path(path : Bytes) -> Int32 = "unlink"

///|
fn c_path(path : String) -> Bytes raise {
  guard !path.contains("\u{0}") else { fail("INVALID_PATH") }
  @utf8.encode(path + "\u{0}")
}

///|
async fn unix_reply(
  s : @raw_fd.RawFdStream,
  code : Int32,
  data : Json,
  sse~ : Bool = false,
) -> Unit {
  let body = if data is Null {
    b""
  } else {
    @utf8.encode(response_text(data, sse))
  }
  let reason = if code == 200 { "OK" } else { "Response" }
  let extra = match code {
    401 => "WWW-Authenticate: Bearer realm=\"actp-gateway\"\r\n"
    405 => "Allow: POST\r\n"
    _ => ""
  }
  s.write(
    @utf8.encode(
      "HTTP/1.1 \{code} \{reason}\r\nConnection: close\r\n" +
      extra +
      (if sse {
        "Content-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\n"
      } else {
        "Content-Type: application/json\r\n"
      }) +
      "Content-Length: \{body.length()}\r\n\r\n",
    ),
  )
  if body.length() > 0 {
    s.write(body)
  }
}

///|
async fn Gateway::unix_request(g : Gateway, s : @raw_fd.RawFdStream) -> Unit {
  let headers : Map[String, String] = Map([])
  let buf = Buffer()
  let mut end = 0
  while end < 4 {
    guard buf.length() < 65536 else { return unix_reply(s, 431, @json.null) }
    let b = s.read_exactly(1)[0]
    buf.write_byte(b)
    end = if b == b"\r\n\r\n"[end] { end + 1 } else if b == 13 { 1 } else { 0 }
  }
  let lines = @utf8.decode(buf.to_bytes()).split("\r\n")
  guard lines.next() is Some(start) &&
    start.split(" ").collect() is [meth, path, "HTTP/1.1" | "HTTP/1.0"] else {
    return unix_reply(s, 400, @json.null)
  }
  for line in lines {
    if line.is_empty() {
      break
    }
    guard line.split_once(":") is Some((name, value)) && name.trim() == name else {
      return unix_reply(s, 400, @json.null)
    }
    let k = name.to_owned().to_lower()
    if headers.contains(k) || k == "transfer-encoding" {
      return unix_reply(s, 400, @json.null)
    }
    headers[k] = value.trim().to_owned()
  }
  if headers.get("origin") is Some(origin) && !loopback_origin(origin) {
    return unix_reply(s, 403, @json.null)
  }
  let cl = headers.get("content-length").unwrap_or("0")
  if meth != "POST" && cl != "0" {
    return unix_reply(s, 400, @json.null)
  }
  if meth == "GET" && path == "/health" {
    return unix_reply(s, 200, {
      "ok": true,
      "service": "actp-gateway",
      "status": "ok",
      "mcp_version": "2026-07-28",
      "endpoints": ["/mcp", "/mcp/compat"],
    })
  }
  if path != "/mcp" && path != "/mcp/compat" {
    return unix_reply(s, 404, @json.null)
  }
  if meth != "POST" {
    return unix_reply(s, 405, @json.null)
  }
  let mode = if path == "/mcp" { "native" } else { "compat" }
  let caller = authenticate(
    g.home,
    headers.get("authorization").unwrap_or(""),
    mode,
  ) catch {
    Fault("FORBIDDEN") => return unix_reply(s, 403, @json.null)
    _ => return unix_reply(s, 401, @json.null)
  }
  guard cl.to_array().iter().all(c => c.is_ascii_digit()) else {
    return unix_reply(s, 400, @json.null)
  }
  let n = @string.parse_int(cl) catch {
    _ => return unix_reply(s, 400, @json.null)
  }
  guard n > 0 && n <= 2097152 else { return unix_reply(s, 413, @json.null) }
  let raw = @utf8.decode(s.read_exactly(n)) catch {
    _ => return unix_reply(s, 400, rpc_error(@json.null, -32700, "Parse error"))
  }
  let (status, reply) = g.rpc_response(
    raw,
    caller,
    mode,
    headers.get("mcp-protocol-version"),
    headers.get("mcp-method"),
    headers.get("mcp-name"),
  )
  unix_reply(
    s,
    status,
    reply,
    sse=wants_sse(headers.get("accept").unwrap_or("")),
  )
}

///|
pub async fn Gateway::unix_serve(g : Gateway, raw : String) -> Unit {
  let path = if raw.has_prefix("~/") {
    @env.get_env_var("HOME").unwrap_or(".") + raw[1:].to_owned()
  } else {
    raw
  }
  let parent = match path.rev_split_once("/") {
    Some((p, _)) => p.to_owned()
    None => "."
  }
  let mut prefix = if parent.has_prefix("/") { "/" } else { "" }
  for part in parent.split("/") {
    if part.is_empty() {
      continue
    }
    prefix += part.to_owned()
    guard @fs.kind(prefix, follow_symlink=false) == Directory else {
      fail("INVALID_PATH")
    }
    prefix += "/"
  }
  let addr = c_path(path)
  guard owned_mode(c_path(parent)) == 0o40700 && owned_mode(addr) == -1 else {
    fail("INVALID_PATH")
  }
  let fd = unix_socket()
  guard fd >= 0 else { fail("SOCKET_ERROR") }
  defer ignore(fd_close(fd))
  guard unix_bind(fd, addr) == 0 else { fail("BIND_FAILED") }
  let id = inode(addr)
  defer (if id != 0UL && inode(addr) == id && owned_mode(addr) >> 12 == 12 {
    ignore(unlink_path(addr))
  })
  guard unix_listen(fd, 64) == 0 else { fail("LISTEN_FAILED") }
  @stdio.stderr.text.write_string("Listening on unix://" + path + "\n")
  @async.with_task_group(async fn(group) {
    let mut active = 0
    while true {
      if active >= 64 {
        @async.sleep(5)
        continue
      }
      let c = unix_accept(fd)
      if c == -1 {
        @async.sleep(5)
        continue
      }
      guard c >= 0 else { fail("ACCEPT_FAILED") }
      active += 1
      group.spawn_bg(
        async fn() {
          defer {
            active -= 1
          }
          let stream = @raw_fd.RawFdStream(as_fd(c))
          defer stream.close()
          @async.with_timeout(75000, async fn() { g.unix_request(stream) })
        },
        allow_failure=true,
      )
    }
  })
}
