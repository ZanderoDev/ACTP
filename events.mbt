///|
fn validate_session_header(value : String) -> Unit raise {
  guard value.length() > 0 &&
    value.length() <= 512 &&
    value.to_array().iter().all(c => c >= '!' && c <= '~') else {
    fail("MCP_INVALID_HEADER")
  }
}

///|
fn rpc_json(bytes : Bytes) -> Json raise {
  try {
    let value = parse_json(@utf8.decode(bytes))
    validate_tree(value, 0)
    guard value is Object(_) else { fail("UPSTREAM_PROTOCOL_ERROR") }
    value
  } catch {
    _ => fail("UPSTREAM_PROTOCOL_ERROR")
  }
}

///|
priv struct SseReader {
  expected : Int32?
  mut line : Buffer
  mut result : Json
  mut first : Bool
  mut comment_only : Bool
  mut cr : Bool
  data : Array[String]
}

///|
fn SseReader::new(expected : Int32?) -> SseReader {
  {
    expected,
    line: Buffer(),
    result: @json.null,
    first: true,
    comment_only: true,
    cr: false,
    data: [],
  }
}

///|
fn SseReader::end_line(p : SseReader) -> Unit raise {
  let mut s = @utf8.decode(p.line.to_bytes()) catch {
    _ => fail("UPSTREAM_PROTOCOL_ERROR")
  }
  p.line = Buffer()
  if p.first && s.has_prefix("\u{feff}") {
    s = s[1:].to_owned()
  }
  p.first = false
  if s == "" {
    if p.data.is_empty() {
      return
    }
    let raw = p.data.join("\n")
    p.data.clear()
    if raw.trim().is_empty() || raw.trim() == "[DONE]" {
      return
    }
    let value = rpc_json(@utf8.encode(raw))
    if !obj(value).contains("result") && field(value, "error") is Null {
      return
    }
    if p.expected is Some(id) && field(value, "id") != @json.to_json(id) {
      return
    }
    p.result = value
  } else if s.has_prefix("data:") {
    p.comment_only = false
    p.data.push(
      if s.has_prefix("data: ") {
        s[6:].to_owned()
      } else {
        s[5:].to_owned()
      },
    )
  } else if !s.has_prefix(":") && !s.trim().is_empty() {
    p.comment_only = false
  }
}

///|
fn SseReader::feed(p : SseReader, bytes : BytesView) -> Unit raise {
  for byte in bytes {
    if !(p.result is Null) {
      break
    }
    if byte == 13 || byte == 10 {
      if !(p.cr && byte == 10) {
        p.end_line()
      }
    } else {
      p.line.write_byte(byte)
    }
    p.cr = byte == 13
  }
}

///|
fn SseReader::finish(p : SseReader) -> Json raise {
  if p.result is Null {
    p.end_line()
  }
  if p.result is Null {
    p.end_line()
  }
  if p.result is Null && p.comment_only && p.expected is None {
    return Json::empty_object()
  }
  guard !(p.result is Null) else { fail("UPSTREAM_PROTOCOL_ERROR") }
  p.result
}
