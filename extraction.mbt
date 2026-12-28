///|
fn entropy(schema : Json) -> Double raise {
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
  guard bits <= 24.0 else { fail("UNSAFE_Q_SCHEMA") }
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
  let cost = entropy(schema)
  guard ctx.bits + cost <= 36 && ctx.broker.bits + cost <= 128 else {
    fail("Q_ENTROPY_BUDGET_EXCEEDED")
  }
  ctx.bits += cost
  ctx.broker.bits += cost
  if ctx.broker.extractor is Some(callback) {
    let response = callback(
      parse_json(v.stringify()),
      parse_json(schema.stringify()),
    )
    return checked_output(response, schema)
  }
  default_extract(v, schema)
}
