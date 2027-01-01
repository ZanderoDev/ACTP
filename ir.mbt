///|
pub(all) suberror Fault {
  Fault(String)
}

///|
fn[T] fail(code : String) -> T raise {
  raise Fault(code)
}

///|
fn parse_json(s : String) -> Json raise {
  @json.parse(s, reject_duplicate_keys=true, preserve_number_repr=true)
}

///|
fn obj(v : Json) -> Map[String, Json] raise {
  guard v is Object(m) else { fail("TYPE_ERROR") }
  m
}

///|
fn arr(v : Json) -> Array[Json] raise {
  guard v is Array(a) else { fail("PIPE_ERROR") }
  a
}

///|
fn str(v : Json) -> String raise {
  guard v is String(s) else { fail("TYPE_ERROR") }
  s
}

///|
fn field(v : Json, k : String) -> Json {
  match v {
    Object(m) => m.get(k).unwrap_or(@json.null)
    _ => @json.null
  }
}

///|
fn name_ok(s : String) -> Bool {
  let a = s.to_array()
  a.length() > 0 &&
  !s.has_prefix("__") &&
  !a[0].is_ascii_digit() &&
  a.iter().all(c => c.is_ascii_alphabetic() || c.is_ascii_digit() || c == '_')
}

///|
priv enum Expr {
  Lit(Json)
  Var(String)
  Seq(Array[Expr])
  Dict(Map[String, Expr])
  Call(String, Array[Expr], Map[String, Expr])
  Bin(String, Expr, Expr)
}

///|
priv struct Parser {
  tokens : Array[String]
  mut i : Int32
}

///|
fn tokenize(s : String) -> Parser raise {
  guard s.char_length() <= 16384 else {
    diagnostic("BUDGET_EXCEEDED", "Plan source exceeds 16KB safety limit.")
  }
  guard !s.contains_char('\u0000') else {
    diagnostic("COMPILE_ERROR", "Plan source must not contain null bytes.")
  }
  let a = s.to_array()
  let ts = []
  let mut i = 0
  while i < a.length() {
    let start = i
    let c = a[i]
    i += 1
    if c == '\n' {
      ts.push(";")
      continue
    }
    if c.is_whitespace() {
      continue
    }
    if c == '#' {
      while i < a.length() && a[i] != '\n' {
        i += 1
      }
      continue
    }
    if c == '"' || c == '\'' {
      let triple = a.get(i) == Some(c) && a.get(i + 1) == Some(c)
      if triple {
        i += 2
      }
      let b = StringBuilder()
      b.write_char('"')
      while i < a.length() &&
            (
              a[i] != c ||
              (triple && (a.get(i + 1) != Some(c) || a.get(i + 2) != Some(c)))
            ) {
        if a[i].to_int() < 32 {
          let q = Json::string(a[i].to_string()).stringify()
          b.write_string(q[1:q.length() - 1].to_owned())
          i += 1
          continue
        }
        if a[i] == '\\' {
          i += 1
          guard i < a.length() else { fail("COMPILE_ERROR") }
          if a[i] != '\'' {
            b.write_char('\\')
          }
        } else if a[i] == '"' {
          b.write_char('\\')
        }
        b.write_char(a[i])
        i += 1
      }
      guard i < a.length() else { fail("COMPILE_ERROR") }
      i += if triple { 3 } else { 1 }
      b.write_char('"')
      ts.push(b.to_string())
      continue
    }
    if c.is_ascii_alphabetic() || c == '_' {
      while i < a.length() &&
            (
              a[i].is_ascii_alphabetic() ||
              a[i].is_ascii_digit() ||
              "_.".contains_char(a[i])
            ) {
        i += 1
      }
    } else if c.is_ascii_digit() || c == '-' {
      while i < a.length() &&
            (a[i].is_ascii_digit() || ".eE+-".contains_char(a[i])) {
        i += 1
      }
    } else if "=!<>".contains_char(c) && i < a.length() && a[i] == '=' {
      i += 1
    }
    ts.push(String::from_array(a[start:i]))
  }
  { tokens: ts, i: 0, }
}

///|
fn Parser::peek(p : Parser) -> String {
  p.tokens.get(p.i).unwrap_or("")
}

///|
fn Parser::accept(p : Parser, s : String) -> Bool {
  if p.peek() == s {
    p.i += 1
    true
  } else {
    false
  }
}

///|
fn Parser::take(p : Parser) -> String raise {
  let t = p.peek()
  guard t != "" else { fail("COMPILE_ERROR") }
  p.i += 1
  t
}

///|
fn Parser::need(p : Parser, s : String) -> Unit raise {
  guard p.accept(s) else { fail("COMPILE_ERROR") }
}

///|
fn Parser::expr(p : Parser, d : Int32, min_prec : Int32) -> Expr raise {
  guard d <= 48 else { fail("BUDGET_EXCEEDED") }
  let t = p.take()
  if t == "-" || t.has_prefix("--") || t.has_prefix("+") {
    diagnostic("TOTALITY_VIOLATION", "Disallowed expression node: 'UnaryOp'.")
  }
  if t.has_prefix("__") && p.peek() == "(" {
    bad_builtin(t)
  }
  let mut x : Expr = match t {
    "True" | "true" => Lit(true)
    "False" | "false" => Lit(false)
    "None" | "null" => Lit(@json.null)
    "not" => Bin("not", p.expr(d + 1, 4), Lit(@json.null))
    "(" => {
      let e = p.expr(d + 1, 1)
      if p.accept(",") {
        let values = [e]
        while !p.accept(")") {
          values.push(p.expr(d + 1, 1))
          if !p.accept(",") {
            p.need(")")
            break
          }
        }
        Seq(values)
      } else {
        p.need(")")
        e
      }
    }
    "[" => {
      let items = []
      while !p.accept("]") {
        items.push(p.expr(d + 1, 1))
        if !p.accept(",") {
          p.need("]")
          break
        }
      }
      Seq(items)
    }
    "{" => {
      let m = Map([])
      while !p.accept("}") {
        let key = str(parse_json(p.take()))
        guard !m.contains(key) && !key.has_prefix("__") else {
          fail("COMPILE_ERROR")
        }
        p.need(":")
        m[key] = p.expr(d + 1, 1)
        if !p.accept(",") {
          p.need("}")
          break
        }
      }
      Dict(m)
    }
    _ if name_ok(t) ||
      (t.contains(".") && t.split(".").all(x => name_ok(x.to_owned()))) =>
      if p.accept("(") {
        let args = []
        let kw = Map([])
        while !p.accept(")") {
          if p.tokens.get(p.i + 1) == Some("=") {
            let k = p.take()
            guard name_ok(k) && !kw.contains(k) else { fail("COMPILE_ERROR") }
            p.need("=")
            kw[k] = p.expr(d + 1, 1)
          } else {
            guard kw.is_empty() else { fail("COMPILE_ERROR") }
            args.push(p.expr(d + 1, 1))
          }
          if !p.accept(",") {
            p.need(")")
            break
          }
        }
        Call(t, args, kw)
      } else {
        Var(t)
      }
    _ => {
      let j = parse_json(t)
      if j is Number(n, ..) && !n.is_finite() && t.contains_any(chars=".eE") {
        diagnostic(
          "COMPILE_ERROR", "Non-finite float constant (NaN/Infinity) is disallowed.",
        )
      }
      Lit(j)
    }
  }
  let mut n = 0
  while true {
    let op = p.peek()
    let prec = match op {
      "|" => 1
      "or" => 2
      "and" => 3
      "==" | "!=" | "<" | ">" | "<=" | ">=" | "in" | "not" => 4
      _ => 0
    }
    if prec < min_prec {
      break
    }
    n += 1
    guard n <= 48 else { fail("BUDGET_EXCEEDED") }
    p.i += 1
    if op == "not" {
      p.need("in")
    }
    x = Bin(if op == "not" { "not in" } else { op }, x, p.expr(d + 1, prec + 1))
  }
  x
}

///|
fn compile(plan : String) -> Array[(String, Expr)] raise {
  let p = tokenize(plan)
  let steps = []
  let mut done = false
  while p.peek() != "" {
    if p.accept(";") {
      continue
    }
    guard !done else {
      diagnostic(
        "COMPILE_ERROR", "'return' must be the final statement in the DAG.",
      )
    }
    let id = if p.accept("return") {
      done = true
      guard p.peek() != "" && p.peek() != ";" else {
        diagnostic(
          "COMPILE_ERROR", "Bare 'return' without expression is disallowed.",
        )
      }
      "return"
    } else if p.tokens.get(p.i + 1) == Some("=") {
      let target = p.take()
      guard name_ok(target) else { fail("COMPILE_ERROR") }
      p.need("=")
      target
    } else {
      done = true
      "return"
    }
    steps.push((id, p.expr(0, 1)))
    guard p.peek() == "" || p.accept(";") else { fail("COMPILE_ERROR") }
  }
  guard !steps.is_empty() else {
    diagnostic("COMPILE_ERROR", "Empty ACTP plan.")
  }
  check_tree_budget(steps)
  guard steps.length() <= 32 else {
    diagnostic(
      "BUDGET_EXCEEDED",
      "Plan has " + steps.length().to_string() + " steps; max allowed is 32.",
    )
  }
  steps
}
