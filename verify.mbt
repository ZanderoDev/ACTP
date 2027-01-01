///|
fn verify_pred(p : Expr) -> Unit raise {
  match p {
    Bin("not", x, _) => verify_pred(x)
    Bin("and" | "or", x, y) => {
      verify_pred(x)
      verify_pred(y)
    }
    Bin("==" | "!=" | "<" | ">" | "<=" | ">=" | "in" | "not in", Var(_), y) =>
      if !(y is Var(_)) {
        ignore(literal(y))
      }
    Call("regex", [Var(_), Lit(String(s))], kw) if kw.is_empty() =>
      ignore(regex(s, ""))
    Call("contains", [Var(_), Lit(String(_))], kw) if kw.is_empty() => ()
    _ => fail("COMPILE_ERROR")
  }
}

///|
fn Broker::verify(b : Broker, steps : Array[(String, Expr)]) -> Unit raise {
  let mut sites = 0
  let mut bits = 0.0
  let names : Map[String, Bool] = Map([])
  fn visit(x : Expr, d : Int32) -> Unit raise {
    guard d < 64 else { fail("BUDGET_EXCEEDED") }
    match x {
      Lit(_) => ()
      Var(k) => {
        guard names.contains(k) else {
          b.reject("COMPILE_ERROR", "Undefined variable '" + k + "'.")
        }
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
        let op = b.resolve_name(op)
        match (op, a) {
          ("cap", [Lit(String(_))]) | ("branch", [_, _, _]) if kw.is_empty() =>
            ()
          ("cap", _) =>
            b.reject("COMPILE_ERROR", "cap() requires a literal handle string.")
          ("get", [_, Lit(String(k))]) if kw.is_empty() => {
            guard k != "" && !k.has_prefix("__") else {
              b.reject(
                "AST_SANDBOX_VIOLATION",
                "Disallowed key '" + k + "' in get().",
              )
            }
          }
          ("get", _) =>
            b.reject(
              "COMPILE_ERROR", "get(obj, 'key') requires 2 positional args (target, string literal key) and no keywords.",
            )
          ("template", [Lit(String(fmt))]) => {
            let placeholders = Map([])
            for key, _ in kw {
              placeholders[key] = @json.null
            }
            ignore(render(fmt, placeholders))
          }
          ("q_extract", [_]) if kw.length() == 1 && kw.contains("schema") => {
            bits += b.schema_cost(literal(kw["schema"]))
            b.check_entropy(bits)
          }
          (_, []) if b.tools.contains(op) => {
            sites += 1
            guard sites <= b.max_sites else {
              b.reject("BUDGET_EXCEEDED", "Too many tool call sites in plan.")
            }
          }
          _ if !op.contains(".") => bad_builtin(op)
          _ if !a.is_empty() =>
            b.reject(
              "COMPILE_ERROR", "Tool calls must use named keyword arguments (ns.fn(k=v)).",
            )
          _ => b.reject("UNKNOWN_TOOL", "Tool '" + op + "' is not registered.")
        }
        visit(Seq(a), d + 1)
        visit(Dict(kw), d + 1)
      }
      _ => fail("COMPILE_ERROR")
    }
  }
  let types = Map([])
  for (k, x) in steps {
    visit(x, 0)
    if b.strict_types {
      types[k] = infer(x, types)
    }
    names[k] = true
  }
}

///|
fn infer(e : Expr, types : Map[String, String]) -> String raise {
  match e {
    Var(k) => types.get(k).unwrap_or("?")
    Lit(String(_)) | Call("template", _, _) => "string"
    Lit(_) => "scalar"
    Call("branch", [_, l, r], _) => {
      let left = infer(l, types)
      let right = infer(r, types)
      if left == right {
        left
      } else {
        left + "," + right
      }
    }
    Dict(_) | Call("q_extract", _, _) => "object"
    Seq(_) => "array"
    Call("get", [src, _], _) => {
      guard infer(src, types).split(",").all(t => t == "?" || t == "object") else {
        fail("TYPE_ERROR")
      }
      "?"
    }
    Bin("|", left, Call(op, args, opts)) => {
      if op == "sort" &&
        opts.get("desc") is Some(Lit(v)) &&
        !(v is True || v is False) {
        fail("TYPE_ERROR")
      }
      if op == "slice" || op == "lines" {
        for arg in args {
          if arg is Lit(Number(_, ..)) &&
            literal(arg).stringify().contains_any(chars=".eE") {
            fail("TYPE_ERROR")
          }
          guard infer(arg, types).split(",").all(k => k == "scalar" || k == "?") else {
            fail("TYPE_ERROR")
          }
        }
      }
      let kind = infer(left, types)
      let allowed = match op {
        "count" => ["array", "object", "string"]
        "select" => ["array", "object"]
        "filter" | "slice" => ["array", "string"]
        "lines" => ["array", "string", "object", "scalar"]
        _ => ["array"]
      }
      guard kind.split(",").all(t => t == "?" || allowed.contains(t.to_owned())) else {
        fail("TYPE_ERROR")
      }
      match op {
        "count" => "scalar"
        "group_count" => "object"
        "lines" => "string"
        "sort" | "join" => "array"
        _ => kind
      }
    }
    _ => "?"
  }
}

///|
/// Propagate argument and branch labels before invoking the first handler.
fn Broker::check_flows(
  b : Broker,
  steps : Array[(String, Expr)],
  approval : String,
  authorized : Json,
) -> Unit raise {
  let vars : Map[String, Label] = Map([])
  let mut matched = 0
  let mut writes = false
  fn flow(x : Expr, pc : Label) -> Label raise {
    match x {
      Lit(_) => pc
      Var(k) => pc.join(vars.get(k).unwrap_or(trusted()))
      Seq(items) => {
        let mut result = pc
        for item in items {
          result = result.join(flow(item, pc))
        }
        result
      }
      Dict(m) => flow(Seq(m.values().collect()), pc)
      Bin("|", left, Call("filter", _, _)) => flow(left, pc)
      Bin(_, left, right) => flow(left, pc).join(flow(right, pc))
      Call("branch", [condition, left, right], _) => {
        let nested = flow(condition, pc)
        flow(left, nested).join(flow(right, nested))
      }
      Call("q_extract", [arg], _) => {
        let v = flow(arg, pc)
        pc.join({
          provenance: v.provenance,
          level: v.level.min(1),
          readers: v.readers,
        })
      }
      Call("cap", [Lit(String(id))], _) =>
        pc.join(b.cap_labels.get(id).unwrap_or(trusted()))
      Call(raw, a, kw) => {
        let name = b.resolve_name(raw)
        let mut inputs = flow(Seq(a), pc)
        let labels = Map([])
        for k, e in kw {
          let l = flow(e, pc)
          labels[k] = l
          inputs = inputs.join(l)
        }
        guard b.tools.get(name) is Some(tool) else { return inputs }
        let args = Some(literal(Dict(kw))) catch { _ => None }
        if args is Some(data) {
          validate(tool.schema, data, 0)
        }
        guard inputs.allows(tool.egress) else {
          fail("IFC_CONFIDENTIALITY_BLOCK")
        }
        let approved = if approval == "" {
          false
        } else if b.home != "" {
          text(authorized, "tool") == name &&
          (
            args is None ||
            (
              args is Some(v) &&
              canonical(v) == canonical(field(authorized, "args"))
            )
          )
        } else if b.approvals.get(approval) is Some((key, exp, n)) &&
          n == name &&
          exp > @env.now() {
          args is None ||
          (args is Some(v) && key == hash(canonical(@json.to_json((name, v)))))
        } else {
          false
        }
        if approved {
          if writes && args is None {
            fail("INVALID_APPROVAL")
          }
          matched += 1
        }
        if tool.risk == 2 && b.home != "" && approval != "" && !approved {
          fail("INVALID_APPROVAL")
        }
        if !approved && b.requires_approval(tool, pc, labels) {
          fail("IFC_INTEGRITY_BLOCK")
        }
        if tool.risk == 2 && !approved && b.tainted && b.home == "" {
          fail("IFC_CONTROL_PLANE_BLOCK")
        }
        if tool.risk > 0 {
          writes = true
        }
        inputs.join(tool.output)
      }
    }
  }
  for (key, e) in steps {
    vars[key] = flow(e, trusted())
  }
  if approval != "" && matched != 1 {
    fail("INVALID_APPROVAL")
  }
}

///|
fn Broker::requires_approval(
  b : Broker,
  t : Tool,
  pc : Label,
  labels : Map[String, Label],
) -> Bool {
  let limit = 2 - t.risk
  if pc.level > limit {
    return true
  }
  for k, label in labels {
    let allowed = t.param_limits.get(k).unwrap_or(limit)
    if label.level <= allowed {
      continue
    }
    if t.risk == 2 &&
      !t.param_limits.contains(k) &&
      pc.level == 0 &&
      !b.tainted &&
      label.level == 1 &&
      t.guards.iter().any(g => text(g, "arg") == k) {
      continue
    }
    return true
  }
  false
}
