///|
fn display(v : Json) -> String {
  match v {
    String(s) => s
    True => "True"
    False => "False"
    Null => "None"
    _ => v.stringify()
  }
}

///|
fn rank(v : Json) -> Int32 {
  match v {
    True | False => 0
    Number(_, ..) => 1
    String(_) => 2
    Null => 4
    _ => 3
  }
}

///|
fn cmp(a : Json, b : Json) -> Int32 {
  if rank(a) != rank(b) {
    return rank(a).compare(rank(b))
  }
  if a is Number(x, ..) && b is Number(y, ..) {
    if x != y {
      return x.compare(y)
    }
    let l = canonical(a)
    let r = canonical(b)
    if !l.contains_any(chars=".eE") && !r.contains_any(chars=".eE") && x != 0 {
      let sign = if x < 0 { -1 } else { 1 }
      if l.length() != r.length() {
        return sign * l.length().compare(r.length())
      }
      return sign * l.compare(r)
    }
    return 0
  }
  if a is String(s) && b is String(t) {
    return lexical(s, t)
  }
  lexical(canonical(a), canonical(b))
}

///|
fn cell(row : Json, k : String) -> Json {
  if row is Object(_) {
    field(row, k)
  } else {
    row
  }
}

///|
fn literal(e : Expr) -> Json raise {
  match e {
    Lit(v) => v
    Seq(a) => Json::array(a.map(x => literal(x)))
    Dict(m) => {
      let out = Map([])
      for k, v in m {
        out[k] = literal(v)
      }
      Json::object(out)
    }
    _ => fail("COMPILE_ERROR")
  }
}

///|
fn pred_value(x : Expr, row : Json) -> Json raise {
  match x {
    Var(k) => cell(row, k)
    _ => literal(x)
  }
}

///|
fn predicate(
  e : Expr,
  row : Json,
  budget~ : Ref[Int32] = Ref(65536),
) -> Bool raise {
  match e {
    Bin("and", l, r) => predicate(l, row, budget~) && predicate(r, row, budget~)
    Bin("or", l, r) => predicate(l, row, budget~) || predicate(r, row, budget~)
    Bin("not", l, _) => !predicate(l, row, budget~)
    Bin(op, l, r) => {
      let a = pred_value(l, row)
      let b = pred_value(r, row)
      let c = cmp(a, b)
      match op {
        "==" => c == 0
        "!=" => c != 0
        "in" | "not in" => {
          let found = match b {
            Array(items) => items.iter().any(x => cmp(a, x) == 0)
            String(s) => a is String(t) && s.contains(t)
            _ => false
          }
          found == (op == "in")
        }
        _ if rank(a) != rank(b) || rank(a) == 0 || rank(a) > 2 => false
        ">" => c > 0
        ">=" => c >= 0
        "<" => c < 0
        "<=" => c <= 0
        _ => fail("COMPILE_ERROR")
      }
    }
    Call(op, [Var(k), Lit(String(p))], kw) if kw.is_empty() => {
      let v = cell(row, k)
      if v is Null {
        return false
      }
      match op {
        "contains" => display(v).contains(p)
        "regex" => {
          let s = display(v)
          guard s.char_length() <= 4096 else {
            diagnostic(
              "BUDGET_EXCEEDED", "regex() input exceeds 4096 chars safety cap.",
            )
          }
          guard s.char_length() <= budget.val else {
            diagnostic(
              "BUDGET_EXCEEDED", "Per-plan cumulative regex scan character budget exceeded.",
            )
          }
          budget.val -= s.char_length()
          regex(p, s)
        }
        _ => fail("COMPILE_ERROR")
      }
    }
    _ => fail("COMPILE_ERROR")
  }
}

///|
fn lines(s : String) -> Array[String] {
  let buf = StringBuilder()
  let mut cr = false
  for c in s {
    if !(cr && c == '\n') {
      if [10, 11, 12, 13, 28, 29, 30, 133, 8232, 8233].contains(c.to_int()) {
        buf.write_char('\n')
      } else {
        buf.write_char(c)
      }
    }
    cr = c == '\r'
  }
  let a = buf.to_string().split("\n").map(v => v.to_owned()).collect()
  if a.last() == Some("") {
    ignore(a.pop())
  }
  a
}

///|
fn integer(v : Json) -> Int32 raise {
  guard v is Number(x, ..) &&
    x.to_int().to_double() == x &&
    !v.stringify().contains_any(chars=".eE") else {
    fail("PIPE_ERROR")
  }
  x.to_int()
}

///|
fn[T] cut(a : Array[T], args : Array[Json]) -> Array[T] raise {
  fn bound(v : Json) -> Int32 raise {
    let i = integer(v)
    if i < 0 {
      (a.length() + i).max(0)
    } else {
      i.min(a.length())
    }
  }
  let l = bound(args[0])
  let r = if args.length() == 1 || args[1] is Null {
    a.length()
  } else {
    bound(args[1])
  }
  a[l:r.max(l)].to_owned()
}

///|
fn project(row : Json, keys : Array[String]) -> Json {
  guard row is Object(_) else { return row }
  let out = Map([])
  for k in keys {
    out[k] = field(row, k)
  }
  Json::object(out)
}

///|
fn pipe(
  v : Json,
  op : String,
  args : Array[Json],
  kw : Map[String, Json],
  broker? : Broker,
) -> Json raise {
  match (op, args) {
    ("count", []) =>
      match v {
        Array(a) => @json.to_json(a.length())
        Object(m) => @json.to_json(m.length())
        String(s) => @json.to_json(lines(s).length())
        _ =>
          diagnostic(
            "PIPE_ERROR",
            "count() requires a list, dict, or string, got " +
            cas_info(v).0 +
            ".",
          )
      }
    ("select", [_, ..]) => {
      let keys = args.map(x => str(x))
      if v is Object(_) {
        project(v, keys)
      } else {
        Json::array(arr(v).map(x => project(x, keys)))
      }
    }
    ("sort", [String(k)]) => {
      let sign = match kw.get("desc") {
        None | Some(False) => 1
        Some(True) => -1
        _ => fail("PIPE_ERROR")
      }
      let a = arr(v).copy()
      a.mut_view().stable_sort_by((x, y) => sign * cmp(cell(x, k), cell(y, k)))
      Json::array(a)
    }
    ("group_count", [String(k)]) => {
      let counts : Map[String, Int32] = Map([])
      let kinds = Map([])
      for row in arr(v) {
        let value = cell(row, k)
        let key = display(value)
        let t = if row is Object(m) && !m.contains(k) {
          -1
        } else {
          rank(value)
        }
        guard kinds.get(key).unwrap_or(t) == t else {
          if broker is Some(b) {
            b.detail = "group_count() key collision. Normalize field types first."
          }
          fail("PIPE_ERROR")
        }
        kinds[key] = t
        counts[key] = counts.get(key).unwrap_or(0) + 1
      }
      let keys = counts.keys().collect()
      keys.mut_view().stable_sort_by((x, y) => counts[y].compare(counts[x]))
      let out = Map([])
      for k in keys {
        out[k] = @json.to_json(counts[k])
      }
      Json::object(out)
    }
    ("slice", [_] | [_, _]) =>
      match v {
        String(s) => @json.to_json(String::from_array(cut(s.to_array(), args)))
        _ => Json::array(cut(arr(v), args))
      }
    ("lines", [_] | [_, _]) =>
      @json.to_json(cut(lines(display(v)), args).join("\n"))
    ("join", [Array(right)]) => {
      guard kw.get("on") is Some(String(k)) else { fail("PIPE_ERROR") }
      let index : Map[String, Array[Map[String, Json]]] = Map([])
      for row in right {
        if row is Object(m) && m.contains(k) {
          index.get_or_init(canonical(m[k]), () => []).push(m)
        }
      }
      let out = []
      for row in arr(v) {
        if row is Object(m) && m.contains(k) {
          for other in index.get(canonical(m[k])).unwrap_or([]) {
            let limit = match broker {
              Some(b) => b.max_join_rows
              None => 50000
            }
            guard out.length() < limit else {
              if broker is Some(b) {
                b.detail = "join() exceeded J_max=" +
                  limit.to_string() +
                  " rows."
              }
              fail("BUDGET_EXCEEDED")
            }
            let merged = m.copy()
            for key, val in other {
              merged[key] = val
            }
            out.push(Json::object(merged))
          }
        }
      }
      Json::array(out)
    }
    _ => fail("PIPE_ERROR")
  }
}
