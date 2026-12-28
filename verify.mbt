///|
fn verify_pred(p : Expr) -> Unit raise {
  match p {
    Bin("not", x, _) => verify_pred(x)
    Bin("and" | "or", x, y) => {
      verify_pred(x)
      verify_pred(y)
    }
    Bin("==" | "!=" | "<" | ">" | "<=" | ">=" | "in" | "not in", Var(_), y) =>
      ignore(literal(y))
    Call("regex", [Var(_), Lit(String(s))], kw) if kw.is_empty() =>
      ignore(regex(s, ""))
    Call("contains", [Var(_), Lit(String(_))], kw) if kw.is_empty() => ()
    _ => fail("COMPILE_ERROR")
  }
}

///|
fn Broker::verify(b : Broker, steps : Array[(String, Expr)]) -> Unit raise {
  let names : Map[String, Bool] = Map([])
  fn visit(x : Expr, d : Int32) -> Unit raise {
    guard d < 64 else { fail("BUDGET_EXCEEDED") }
    match x {
      Lit(_) => ()
      Var(k) => {
        guard names.contains(k) else { fail("UNKNOWN_VARIABLE") }
      }
      Seq(a) =>
        for item in a {
          visit(item, d + 1)
        }
      Dict(m) =>
        for _, v in m {
          visit(v, d + 1)
        }
      Bin("|", left, Call(op, a, kw)) => {
        visit(left, d + 1)
        match (op, a) {
          ("filter", [p]) if kw.is_empty() => {
            verify_pred(p)
            return
          }
          ("count", [])
          | ("group_count", [_])
          | ("select", [_, ..])
          | ("slice" | "lines", [_] | [_, _]) if kw.is_empty() => ()
          ("sort", [_]) if kw.is_empty() ||
            (kw.length() == 1 && kw.contains("desc")) => ()
          ("join", [_]) if kw.length() == 1 && kw.contains("on") => ()
          _ => fail("COMPILE_ERROR")
        }
        visit(Seq(a), d + 1)
        visit(Dict(kw), d + 1)
      }
      Call(op, a, kw) => {
        match (op, a) {
          ("cap", [_]) | ("get", [_, _]) | ("branch", [_, _, _]) if kw.is_empty() =>
            ()
          ("template", [_]) => ()
          ("q_extract", [_]) if kw.length() == 1 && kw.contains("schema") =>
            ignore(obj(literal(kw["schema"])))
          (_, []) if b.tools.contains(op) => ()
          _ => fail("UNKNOWN_TOOL")
        }
        visit(Seq(a), d + 1)
        visit(Dict(kw), d + 1)
      }
      _ => fail("COMPILE_ERROR")
    }
  }
  for (k, x) in steps {
    visit(x, 0)
    names[k] = true
  }
}
