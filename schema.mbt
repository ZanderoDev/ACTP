///|
fn validate(schema : Json, v : Json, d : Int32) -> Unit raise {
  guard d <= 32 else { fail("BUDGET_EXCEEDED") }
  let s = obj(schema)
  for key in s.keys() {
    guard [
      "type", "properties", "required", "additionalProperties", "enum", "const",
      "items", "anyOf", "oneOf", "allOf", "minimum", "maximum", "minLength", "maxLength",
      "description", "title", "default", "$schema", "examples", "minItems", "maxItems",
    ].contains(key) else {
      fail("UNSUPPORTED_SCHEMA")
    }
  }
  if s.get("type") is Some(t) {
    let types = if t is Array(a) { a } else { [t] }
    guard types
      .iter()
      .any(x => {
        match x {
          String("number") => v is Number(_, ..)
          String("integer") =>
            v is Number(n, ..) && n.is_finite() && n.trunc() == n
          String("boolean") => v is True || v is False
          String("object") => v is Object(_)
          String("array") => v is Array(_)
          String("string") => v is String(_)
          String("null") => v is Null
          _ => false
        }
      }) else {
      fail("SCHEMA_VIOLATION")
    }
  }
  if s.get("enum") is Some(a) && !arr(a).contains(v) {
    fail("SCHEMA_VIOLATION")
  }
  if s.get("const") is Some(c) && c != v {
    fail("SCHEMA_VIOLATION")
  }
  for k in ["anyOf", "oneOf", "allOf"] {
    if s.get(k) is Some(a) {
      let choices = arr(a)
      let mut n = 0
      for sub in choices {
        try {
          validate(sub, v, d + 1)
          n += 1
        } catch {
          Fault("SCHEMA_VIOLATION") => ()
          e => raise e
        }
      }
      if n == 0 ||
        (k == "oneOf" && n != 1) ||
        (k == "allOf" && n != choices.length()) {
        fail("SCHEMA_VIOLATION")
      }
    }
  }
  if v is Object(m) {
    if s.get("required") is Some(req) {
      for k in arr(req) {
        guard m.contains(str(k)) else { fail("SCHEMA_VIOLATION") }
      }
    }
    let props = obj(s.get("properties").unwrap_or(Json::empty_object()))
    for k, x in m {
      if props.get(k) is Some(sub) {
        validate(sub, x, d + 1)
      } else {
        match s.get("additionalProperties") {
          Some(False) => fail("SCHEMA_VIOLATION")
          Some(Object(_) as sub) => validate(sub, x, d + 1)
          _ => ()
        }
      }
    }
  }
  if v is Array(a) && s.get("items") is Some(sub) {
    for item in a {
      validate(sub, item, d + 1)
    }
  }
  let (lo, hi, num) = match v {
    String(t) => ("minLength", "maxLength", t.char_length().to_double())
    Array(a) => ("minItems", "maxItems", a.length().to_double())
    Number(n, ..) => ("minimum", "maximum", n)
    _ => return
  }
  if (s.get(lo) is Some(Number(n, ..)) && num < n) ||
    (s.get(hi) is Some(Number(n, ..)) && num > n) {
    fail("SCHEMA_VIOLATION")
  }
}
