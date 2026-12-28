///|
async fn Broker::guard_args(
  b : Broker,
  guards : Array[Json],
  args : Json,
  egress~ : String = "external",
) -> Unit {
  let violation = if b.home == "" {
    "VALUE_GUARD_VIOLATION"
  } else {
    "VALUE_GUARD_FAILED"
  }
  for rule in guards {
    let arg = str(field(rule, "arg"))
    guard obj(args).get(arg) is Some(v) else { fail(violation) }
    let op = str(field(rule, "op"))
    let rhs = if field(rule, "ref") is String(key) {
      guard !obj(rule).contains("value") else { fail("INVALID_VALUE_GUARD") }
      let source = b.resolve(key)
      guard source.label.level == 0 else { fail("GUARD_UNTRUSTED_REF") }
      guard source.label.allows(egress) else {
        fail("IFC_CONFIDENTIALITY_BLOCK")
      }
      if field(rule, "ref_key") is String(k) {
        match source.data {
          Array(rows) => {
            let values = []
            for row in rows {
              guard row is Object(m) else { fail(violation) }
              if m.get(k) is Some(value) {
                values.push(value)
              }
            }
            Json::array(values)
          }
          Object(m) =>
            match m.get(k) {
              Some(v) => v
              None => fail(violation)
            }
          _ => fail(violation)
        }
      } else {
        source.data
      }
    } else {
      guard obj(rule).get("value") is Some(value) else {
        fail("INVALID_VALUE_GUARD")
      }
      value
    }
    let ok = guard_predicate(op, v, rhs)
    guard ok else { fail(violation) }
  }
}

///|
fn guard_operand(v : Json, depth : Int32) -> Unit raise {
  guard depth <= 128 else { fail("GUARD_TYPE_MISMATCH") }
  match v {
    Number(n, ..) =>
      if !n.is_finite() || v.stringify().contains_any(chars=".eE") {
        fail("GUARD_TYPE_MISMATCH")
      }
    Array(a) =>
      for item in a {
        guard_operand(item, depth + 1)
      }
    Object(o) =>
      for _, item in o {
        guard_operand(item, depth + 1)
      }
    _ => ()
  }
}

// Equality still checks the types of all shared fields after a value mismatch.

///|
fn guard_equal(a : Json, b : Json, membership : Bool) -> Bool raise {
  match (a, b) {
    (Array(xs), Array(ys)) => {
      let mut equal = xs.length() == ys.length()
      for i in 0..<xs.length().min(ys.length()) {
        if !guard_equal(xs[i], ys[i], membership) {
          equal = false
        }
      }
      equal
    }
    (Object(x), Object(y)) => {
      let mut equal = x.length() == y.length()
      for k, v in x {
        if y.get(k) is Some(w) {
          if !guard_equal(v, w, membership) {
            equal = false
          }
        } else {
          equal = false
        }
      }
      equal
    }
    _ if rank(a) != rank(b) || rank(a) == 3 =>
      if membership {
        false
      } else {
        fail("GUARD_TYPE_MISMATCH")
      }
    _ => cmp(a, b) == 0
  }
}

///|
fn guard_predicate(op : String, lhs : Json, rhs : Json) -> Bool raise {
  guard_operand(lhs, 0)
  guard_operand(rhs, 0)
  match op {
    "==" | "!=" => guard_equal(lhs, rhs, false) == (op == "==")
    "in" => {
      guard rhs is Array(items) else { fail("GUARD_TYPE_MISMATCH") }
      items.iter().any(v => guard_equal(lhs, v, true))
    }
    "startswith" => {
      guard lhs is String(s) && rhs is String(prefix) else {
        fail("GUARD_TYPE_MISMATCH")
      }
      s.has_prefix(prefix)
    }
    "<" | ">" | "<=" | ">=" => {
      guard lhs is Number(_, ..) && rhs is Number(_, ..) else {
        fail("GUARD_TYPE_MISMATCH")
      }
      predicate(Bin(op, Lit(lhs), Lit(rhs)), @json.null)
    }
    _ => fail("INVALID_VALUE_GUARD")
  }
}
