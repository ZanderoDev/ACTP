///|
fn validate(root : Json, data : Json, depth : Int32) -> Unit raise {
  let mut budget = 50000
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

    guard d <= 32 else { fail("BUDGET_EXCEEDED") }
    let s = obj(schema)
    if s.get("$ref") is Some(String(path)) {
      guard path.has_prefix("#/") else { fail("UNSUPPORTED_SCHEMA") }
      let mut node = root
      for part in path[2:].split("/") {
        let k = part
          .to_owned()
          .replace_all(old="~1", new="/")
          .replace_all(old="~0", new="~")
        guard obj(node).get(k) is Some(next) else { fail("UNSUPPORTED_SCHEMA") }
        node = next
      }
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
      !regex(pattern, t) {
      fail("SCHEMA_VIOLATION")
    }
    if v is Number(n, ..) {
      if s.get("multipleOf") is Some(Number(div, ..)) &&
        (div <= 0 || (n / div).trunc() != n / div) {
        fail("SCHEMA_VIOLATION")
      }
      if (s.get("exclusiveMinimum") is Some(Number(bound, ..)) && n <= bound) ||
        (s.get("exclusiveMaximum") is Some(Number(bound, ..)) && n >= bound) {
        fail("SCHEMA_VIOLATION")
      }
    }
    for key in s.keys() {
      guard [
        "type", "properties", "required", "additionalProperties", "enum", "const",
        "items", "anyOf", "oneOf", "allOf", "minimum", "maximum", "minLength", "maxLength",
        "$defs", "definitions", "$ref", "not", "if", "then", "else", "pattern", "multipleOf",
        "exclusiveMinimum", "exclusiveMaximum", "prefixItems", "uniqueItems", "contains",
        "minContains", "maxContains", "additionalItems", "minProperties", "maxProperties",
        "dependentSchemas", "dependencies", "dependentRequired", "propertyNames",
        "patternProperties", "description", "title", "default", "$schema", "examples",
        "minItems", "maxItems",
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
            if regex(pat, k) {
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
      let prefix = if old && s.get("items") is Some(Array(parts)) {
        parts
      } else {
        arr(s.get("prefixItems").unwrap_or(Json::array([])))
      }
      let tail = if old && s.get("items") is Some(Array(_)) {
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
      Number(n, ..) => ("minimum", "maximum", n)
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
