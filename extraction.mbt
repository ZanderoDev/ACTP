///|
fn entropy(schema : Json, cap~ : Double = 24.0) -> Double raise {
  let mut bits = 0.0
  for key, domain in obj(schema) {
    guard !key.trim().is_empty() else { fail("UNSAFE_Q_SCHEMA") }
    bits += match domain {
      Array(a) if !a.is_empty() && a.length() <= 64 =>
        @math.log2(a.length().max(2).to_double())
      String("bool") => 1.0
      String("int") => 12.0
      _ => fail("UNSAFE_Q_SCHEMA")
    }
  }
  guard bits <= cap else { fail("UNSAFE_Q_SCHEMA") }
  bits
}

///|
fn checked_output(output : Json, schema : Json) -> Json raise {
  guard output is Object(m) && m.length() == obj(schema).length() else {
    fail("Q_EXTRACT_VIOLATION")
  }
  let result = Map([])
  for key, domain in obj(schema) {
    guard m.get(key) is Some(value) else { fail("Q_EXTRACT_VIOLATION") }
    match domain {
      Array(options) => {
        let allowed = options.filter(option => cmp(option, value) == 0)
        guard allowed.get(0) is Some(v) else { fail("Q_EXTRACT_VIOLATION") }
        result[key] = v
      }
      String("bool") if value is True || value is False => result[key] = value
      String("int") => {
        let n = integer(value) catch { _ => fail("Q_EXTRACT_VIOLATION") }
        guard n >= 0 && n <= 4095 else { fail("Q_EXTRACT_VIOLATION") }
        result[key] = value
      }
      _ => fail("Q_EXTRACT_VIOLATION")
    }
  }
  Json::object(result)
}

///|
fn bounded_number(text : String) -> Int32 {
  let chars = text.to_array()
  let mut i = 0
  while i < chars.length() {
    if !chars[i].is_ascii_digit() {
      i += 1
      continue
    }
    let start = i
    let mut value = 0
    while i < chars.length() && chars[i].is_ascii_digit() {
      value = (value * 10 + chars[i].to_int() - 48).min(4095)
      i += 1
    }
    if start > 0 &&
      (word(chars[start - 1]) || ['.', '+', '-'].contains(chars[start - 1])) {
      continue
    }
    if i == chars.length() || (!word(chars[i]) && chars[i] != '.') {
      return value
    }
  }
  0
}

///|
fn mentioned(text : String, term : String) -> Bool {
  if term.is_empty() {
    return false
  }
  let chars = text.to_array()
  let needle = term.to_array()
  for i in 0..<chars.length() {
    if i + needle.length() > chars.length() {
      break
    }
    if i > 0 && word(chars[i - 1]) {
      continue
    }
    let end = i + needle.length()
    if end < chars.length() && word(chars[end]) {
      continue
    }
    if chars[i:end] == needle[:] {
      return true
    }
  }
  false
}

///|
fn default_extract(raw : Json, schema : Json) -> Json raise {
  let text = display(raw).to_lower()
  let out = Map([])
  for k, d in obj(schema) {
    match d {
      Array(options) => {
        out[k] = options[0]
        for x in options {
          if mentioned(text, display(x).to_lower()) {
            out[k] = x
            break
          }
        }
      }
      String("bool") => {
        let tokens = words(text)
        let positive = tokens
          .iter()
          .any(t => ["error", "errors", "crash", "true"].contains(t))
        let normalized = text
          .replace_all(old="=", new=":")
          .replace_all(old="errors", new="error")
          .replace_all(old=": ", new=":")
        out[k] = Json::boolean(
          positive &&
          !["no error", "error:none", "error:false", "error:0"]
          .iter()
          .any(t => mentioned(normalized, t)),
        )
      }
      String("int") => out[k] = @json.to_json(bounded_number(text))
      _ => fail("UNSAFE_Q_SCHEMA")
    }
  }
  Json::object(out)
}

///|
async fn Execution::extract(ctx : Execution, v : Json, schema : Json) -> Json {
  let cost = ctx.broker.schema_cost(schema)
  guard ctx.bits + cost <= ctx.broker.max_q_entropy_per_plan &&
    ctx.broker.bits + cost <= ctx.broker.max_q_entropy_per_session else {
    fail("Q_ENTROPY_BUDGET_EXCEEDED")
  }
  ctx.broker.q_calls += 1
  ctx.bits += cost
  ctx.broker.bits += cost
  if ctx.broker.extractor is Some(callback) {
    let response = ctx.broker.timed("q_extract", async fn() {
      callback(parse_json(v.stringify()), parse_json(schema.stringify()))
    }) catch {
      Fault("HANDLER_TIMEOUT") as err => raise err
      err => {
        if !@async.is_being_cancelled() {
          ctx.broker.bits -= cost
        }
        raise err
      }
    }
    return checked_output(response, schema)
  }
  if ctx.broker.home != "" && ctx.broker.scope != "" {
    return checked_output(extract_fields(v, schema), schema)
  }
  default_extract(v, schema)
}

///|
/// The offline gateway only accepts explicit fields. The standalone broker also supports heuristics.
pub fn extract_fields(raw : Json, schema : Json) -> Json raise {
  let value = if field(raw, "structuredContent") is Object(o) {
    Json::object(o)
  } else if field(raw, "content") is Array([item]) &&
    text(item, "type") == "text" {
    field(item, "text")
  } else {
    raw
  }
  let data = if value is String(s) {
    parse_json(s) catch {
      _ => {
        let fields = Map([])
        for line in lines(s) {
          if line.trim().is_empty() {
            continue
          }
          let parts = line.trim().to_owned().to_array()
          let mut pos = 0
          while pos < parts.length() && (qword(parts[pos]) || parts[pos] == '.') {
            pos += 1
          }
          let name = String::from_array(parts[:pos])
          while pos < parts.length() && parts[pos].is_whitespace() {
            pos += 1
          }
          guard name != "" &&
            !fields.contains(name) &&
            (parts.get(pos) == Some(':') || parts.get(pos) == Some('=')) else {
            fail("Q_EXTRACT_VIOLATION")
          }
          fields[name] = js(
            String::from_array(parts[pos + 1:]).trim().to_owned(),
          )
        }
        Json::object(fields)
      }
    }
  } else {
    value
  }
  guard data is Object(fields) else { fail("Q_EXTRACT_VIOLATION") }
  validate_tree(data, 0) catch {
    _ => fail("Q_EXTRACT_VIOLATION")
  }
  let result = Map([])
  for name, domain in obj(schema) {
    guard fields.get(name) is Some(x) else { fail("Q_EXTRACT_VIOLATION") }
    result[name] = match (domain, x) {
      (String("bool"), String(v)) if ["true", "false"].contains(v.to_lower()) =>
        Json::boolean(v.to_lower() == "true")
      (String("int"), String(v)) if v.length() > 0 &&
        v.length() <= 4 &&
        v.to_array().iter().all(c => c.is_ascii_digit()) =>
        @json.to_json(@string.parse_int(v, radix=10))
      _ => x
    }
  }
  Json::object(result)
}
