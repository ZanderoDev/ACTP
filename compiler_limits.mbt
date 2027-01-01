///|
pub(all) suberror Diagnostic {
  Diagnostic(String, String)
}

///|
fn[T] diagnostic(code : String, message : String) -> T raise {
  raise Diagnostic(code, message)
}

///|
fn bad_builtin(name : String) -> Unit raise {
  diagnostic(
    "COMPILE_ERROR",
    "Unknown builtin '" +
    name +
    "'. Tool calls must use 'namespace.tool(...)' syntax.",
  )
}

// Include implicit context, operator and keyword nodes in Python's AST accounting.

///|
fn check_tree_budget(steps : Array[(String, Expr)]) -> Unit raise {
  let mut nodes = 1
  let mut depth = 0
  fn count(n : Int32, d : Int32) -> Unit {
    nodes += n
    depth = depth.max(d)
  }
  fn inspect(e : Expr, d : Int32) -> Unit raise {
    if d > 20 {
      diagnostic("BUDGET_EXCEEDED", "Plan AST nesting depth exceeds 20.")
    }
    count(1, d)
    match e {
      Lit(Number(_, ..) as v) if v.stringify().has_prefix("-") =>
        count(2, d + 1)
      Lit(_) => ()
      Var(_) => count(1, d + 1)
      Seq(items) => {
        count(1, d + 1)
        for item in items {
          inspect(item, d + 1)
        }
      }
      Dict(m) =>
        for _, item in m {
          count(1, d + 1)
          inspect(item, d + 1)
        }
      Call(name, args, kw) => {
        if name.contains(".") {
          count(4, d + 3)
        } else {
          count(2, d + 2)
        }
        for item in args {
          inspect(item, d + 1)
        }
        for _, item in kw {
          count(1, d + 1)
          inspect(item, d + 2)
        }
      }
      Bin(op, l, r) => {
        count(1, d + 1)
        inspect(l, d + 1)
        if op != "not" {
          inspect(r, d + 1)
        }
      }
    }
  }
  for (name, e) in steps {
    count(if name == "return" { 1 } else { 3 }, 1)
    inspect(e, 2)
  }
  guard nodes <= 300 else {
    diagnostic("BUDGET_EXCEEDED", "Plan AST exceeds 300-node safety limit.")
  }
  guard depth <= 20 else {
    diagnostic("BUDGET_EXCEEDED", "Plan AST nesting depth exceeds 20.")
  }
}

///|
async fn Broker::preflight_caps(
  b : Broker,
  steps : Array[(String, Expr)],
) -> Unit {
  let references = []
  fn collect(e : Expr) -> Unit {
    match e {
      Call("cap", [Lit(String(id))], _) => references.push(id)
      Call(_, args, kw) => {
        for arg in args {
          collect(arg)
        }
        for _, arg in kw {
          collect(arg)
        }
      }
      Seq(items) =>
        for item in items {
          collect(item)
        }
      Dict(m) =>
        for _, item in m {
          collect(item)
        }
      Bin(_, l, r) => {
        collect(l)
        collect(r)
      }
      Lit(_) | Var(_) => ()
    }
  }
  for (_, e) in steps {
    collect(e)
  }
  for id in references {
    if id.has_prefix("$") {
      let suffix = id[1:].to_owned()
      guard id.length() <= 4 &&
        suffix != "" &&
        suffix.iter().all(c => c.is_ascii_digit()) &&
        (suffix == "0" || !suffix.has_prefix("0")) else {
        b.reject(
          "CAP_FORGERY_DETECTED",
          "Malformed session register alias '" + id + "'.",
        )
      }
      guard integer(parse_json(suffix)) < b.regs.length() else {
        b.reject(
          "CAP_FORGERY_DETECTED",
          "Session register '" + id + "' is unallocated or out of bounds.",
        )
      }
    } else if !id.has_prefix("cap://") ||
      !id.iter().all(c => c.to_int() < 128) ||
      (!id.contains(".") && !b.heap.contains(id)) {
      b.reject(
        "CAP_FORGERY_DETECTED",
        "Malformed capability handle '" + id + "'.",
      )
    }
    if id.has_prefix("cap://") &&
      id[6:].split_once(".") is Some((cid, sig)) &&
      b.key is Some(key) {
      let expected = @hex.encode(
        @hmac.sum(Sha256, key~, @utf8.encode(b.sid + ":" + cid.to_owned())),
      )[:32].to_owned()
      guard @hmac.equal(@utf8.encode(expected), @utf8.encode(sig.to_owned())) else {
        b.reject(
          "CAP_FORGERY_DETECTED",
          "Invalid HMAC signature on capability handle '" + id + "'.",
        )
      }
    }
    let item = b.resolve(id)
    b.cap_labels[id] = item.label
  }
}
