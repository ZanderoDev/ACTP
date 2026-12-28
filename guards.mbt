///|
async fn Broker::guard_args(
  b : Broker,
  guards : Array[Json],
  args : Json,
) -> Unit {
  for rule in guards {
    let arg = str(field(rule, "arg"))
    guard obj(args).get(arg) is Some(v) else { fail("VALUE_GUARD_FAILED") }
    let op = str(field(rule, "op"))
    let rhs = if field(rule, "ref") is String(key) {
      guard !obj(rule).contains("value") else { fail("INVALID_VALUE_GUARD") }
      let source = b.resolve(key)
      guard source.label.level == 0 else { fail("INVALID_VALUE_GUARD") }
      if field(rule, "ref_key") is String(k) {
        guard obj(source.data).get(k) is Some(val) else {
          fail("INVALID_VALUE_GUARD")
        }
        val
      } else {
        source.data
      }
    } else {
      guard obj(rule).get("value") is Some(value) else {
        fail("INVALID_VALUE_GUARD")
      }
      value
    }
    let ok = match op {
      "==" => cmp(v, rhs) == 0
      "!=" => cmp(v, rhs) != 0
      "startswith" => str(v).has_prefix(str(rhs))
      "in" => arr(rhs).iter().any(x => cmp(v, x) == 0)
      "<" | ">" | "<=" | ">=" => {
        guard v is Number(_, ..) && rhs is Number(_, ..) else {
          fail("VALUE_GUARD_FAILED")
        }
        predicate(Bin(op, Lit(v), Lit(rhs)), @json.null)
      }
      _ => fail("INVALID_VALUE_GUARD")
    }
    guard ok else { fail("VALUE_GUARD_FAILED") }
  }
}
