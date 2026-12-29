///|
fn validate(root : Json, data : Json, depth : Int32) -> Unit raise {
  guard data is Object(_) else { fail("SCHEMA_VIOLATION") }
  validate_tree(data, 0)
  let mut budget = 100000
  fn pattern_match(pattern : String, input : String) -> Bool raise {
    let n = input.char_length()
    let m = pattern.char_length().max(1)
    guard n <= 4096 && m <= budget / n.max(1) else { fail("BUDGET_EXCEEDED") }
    budget -= n.max(1) * m
    regex(pattern, input)
  }
  let nodes = schema_nodes(root)
  let legacy = text(root, "$schema").contains("2019-09")
  let old = text(root, "$schema").contains("draft-07")
  fn check(schema : Json, v : Json, d : Int32) -> Unit raise {
    budget -= 1
    guard budget >= 0 else { fail("BUDGET_EXCEEDED") }
    if schema is True {
      return
    }
    if schema is False {
      fail("SCHEMA_VIOLATION")
    }
    fn matches(sub : Json, x : Json) -> Bool raise {
      try {
        check(sub, x, d + 1)
        true
      } catch {
        Fault("SCHEMA_VIOLATION") => false
        e => raise e
      }
    }

    guard d <= 128 else { fail("BUDGET_EXCEEDED") }
    let s = obj(schema)
    if s.get("$ref") is Some(String(path)) {
      guard nodes.get(path) is Some(node) else { fail("SCHEMA_VIOLATION") }
      check(node, v, d + 1)
      if old {
        return
      }
    }
    if s.get("not") is Some(sub) && matches(sub, v) {
      fail("SCHEMA_VIOLATION")
    }
    if s.get("if") is Some(sub) {
      let key = if matches(sub, v) { "then" } else { "else" }
      if s.get(key) is Some(rule) {
        check(rule, v, d + 1)
      }
    }
    if v is String(t) &&
      s.get("pattern") is Some(String(pattern)) &&
      !pattern_match(pattern, t) {
      fail("SCHEMA_VIOLATION")
    }
    if v is Number(_, ..) {
      if s.get("multipleOf") is Some(div) && !multiple(v, div) {
        fail("SCHEMA_VIOLATION")
      }
      if (s.get("exclusiveMinimum") is Some(bound) && cmp(v, bound) <= 0) ||
        (s.get("exclusiveMaximum") is Some(bound) && cmp(v, bound) >= 0) {
        fail("SCHEMA_VIOLATION")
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
              v is Number(n, ..) &&
              valid_number(v) &&
              n.trunc() == n &&
              !v.stringify().contains_any(chars=".eE")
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
    if s.get("enum") is Some(a) && !arr(a).iter().any(x => cmp(x, v) == 0) {
      fail("SCHEMA_VIOLATION")
    }
    if s.get("const") is Some(c) && cmp(c, v) != 0 {
      fail("SCHEMA_VIOLATION")
    }
    for k in ["anyOf", "oneOf", "allOf"] {
      if s.get(k) is Some(a) {
        let choices = arr(a)
        let mut n = 0
        for sub in choices {
          try {
            check(sub, v, d + 1)
            n += 1
            if k == "anyOf" {
              break
            }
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
      for dep in ["dependencies", "dependentSchemas", "dependentRequired"] {
        if s.get(dep) is Some(rules) {
          for name, sub in obj(rules) {
            if m.contains(name) {
              if sub is Array(req) {
                for k in req {
                  guard m.contains(str(k)) else { fail("SCHEMA_VIOLATION") }
                }
              } else {
                check(sub, v, d + 1)
              }
            }
          }
        }
      }
      for k, x in m {
        if s.get("propertyNames") is Some(rule) {
          check(rule, js(k), d + 1)
        }
        let mut known = false
        if props.get(k) is Some(sub) {
          known = true
          check(sub, x, d + 1)
        }
        if s.get("patternProperties") is Some(patterns) {
          for pat, sub in obj(patterns) {
            if pattern_match(pat, k) {
              known = true
              check(sub, x, d + 1)
            }
          }
        }
        if !known && s.get("additionalProperties") is Some(rule) {
          check(rule, x, d + 1)
        }
      }
    }
    if v is Array(a) {
      let prefix = if (old || legacy) && s.get("items") is Some(Array(parts)) {
        parts
      } else {
        arr(s.get("prefixItems").unwrap_or(Json::array([])))
      }
      let tail = if (old || legacy) && s.get("items") is Some(Array(_)) {
        "additionalItems"
      } else {
        "items"
      }
      let seen : Map[String, Bool] = Map([])
      let mut count = 0
      for i, item in a {
        if s.get("uniqueItems") is Some(True) {
          let key = canonical(item)
          guard !seen.contains(key) else { fail("SCHEMA_VIOLATION") }
          seen[key] = true
        }
        if i < prefix.length() {
          check(prefix[i], item, d + 1)
        } else if s.get(tail) is Some(rule) {
          check(rule, item, d + 1)
        }
        if s.get("contains") is Some(rule) && matches(rule, item) {
          count += 1
        }
      }
      if s.contains("contains") {
        guard count >= integer(s.get("minContains").unwrap_or(@json.to_json(1))) &&
          count <=
          integer(s.get("maxContains").unwrap_or(@json.to_json(a.length()))) else {
          fail("SCHEMA_VIOLATION")
        }
      }
    }
    let (lo, hi, num) = match v {
      String(t) => ("minLength", "maxLength", t.char_length().to_double())
      Array(a) => ("minItems", "maxItems", a.length().to_double())
      Object(m) => ("minProperties", "maxProperties", m.length().to_double())
      Number(_, ..) => {
        if (s.get("minimum") is Some(bound) && cmp(v, bound) < 0) ||
          (s.get("maximum") is Some(bound) && cmp(v, bound) > 0) {
          fail("SCHEMA_VIOLATION")
        }
        return
      }
      _ => return
    }
    if (s.get(lo) is Some(Number(n, ..)) && num < n) ||
      (s.get(hi) is Some(Number(n, ..)) && num > n) {
      fail("SCHEMA_VIOLATION")
    }
  }

  check(root, data, depth)
}

///|
fn canonical(v : Json) -> String {
  match v {
    Object(m) => {
      let keys = m.keys().collect()
      keys.sort()
      "{" +
      keys.map(k => js(k).stringify() + ":" + canonical(m[k])).join(",") +
      "}"
    }
    Array(a) => "[" + a.map(canonical).join(",") + "]"
    Number(n, ..) if n == 0 => "0"
    Number(_, ..) =>
      v
      .stringify()
      .strip_suffix(".0")
      .map(s => s.to_owned())
      .unwrap_or(v.stringify())
    _ => v.stringify()
  }
}

///|
fn validate_tree(v : Json, d : Int32) -> Unit raise {
  guard d <= 128 else { fail("SCHEMA_VIOLATION") }
  match v {
    Object(m) =>
      for _, x in m {
        validate_tree(x, d + 1)
      }
    Array(a) =>
      for x in a {
        validate_tree(x, d + 1)
      }
    Number(_, ..) if !valid_number(v) => fail("SCHEMA_VIOLATION")
    _ => ()
  }
}

///|
fn decimal_parts(v : Json) -> (String, Int32) raise {
  let raw = v.stringify()
  guard raw.length() <= 4096 else { fail("BUDGET_EXCEEDED") }
  let (mantissa, exp) = match raw.to_lower().split_once("e") {
    Some((m, e)) => (m.to_owned(), @string.parse_int(e.trim_start(chars="+")))
    None => (raw, 0)
  }
  guard exp >= -4096 && exp <= 4096 else { fail("BUDGET_EXCEEDED") }
  let digits = mantissa.trim_start(chars="-").to_owned()
  match digits.split_once(".") {
    Some((whole, frac)) =>
      (whole.to_owned() + frac.to_owned(), exp - frac.length())
    None => (digits, exp)
  }
}

///|
fn multiple(value : Json, divisor : Json) -> Bool raise {
  let (a, x) = decimal_parts(value)
  let (b, y) = decimal_parts(divisor)
  let left = @string.parse_bigint(a + "0".repeat((x - y).max(0)))
  let right = @string.parse_bigint(b + "0".repeat((y - x).max(0)))
  left % right == 0N
}

///|
/// Integer tokens retain their original digits even above Double.MAX_VALUE.
fn valid_number(v : Json) -> Bool {
  guard v is Number(n, repr~) else { return false }
  n.is_finite() ||
  (!n.is_nan() && repr is Some(raw) && !raw.contains_any(chars=".eE"))
}
