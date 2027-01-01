// Opaque plans retain the original text for dispatch under the current policy.

///|
struct CompiledPlan {
  source : String
  steps : Array[(String, Expr)]
}

///|
pub fn compile_plan(source : String) -> CompiledPlan raise {
  let steps = compile(source)
  let defined : Map[String, Bool] = Map([])
  fn validate_node(e : Expr) -> Unit raise {
    match e {
      Lit(_) => ()
      Var(name) => {
        guard defined.contains(name) else { fail("COMPILE_ERROR") }
      }
      Seq(items) =>
        for item in items {
          validate_node(item)
        }
      Dict(fields) =>
        for _, item in fields {
          validate_node(item)
        }
      Bin("|", left, Call(op, args, kw)) => {
        validate_node(left)
        match (op, args) {
          ("filter", [p]) if kw.is_empty() => {
            verify_pred(p)
            return
          }
          ("count", [])
          | ("group_count", [_])
          | ("select", [_, ..])
          | ("slice" | "lines", [_] | [_, _]) if kw.is_empty() => ()
          ("join", [_]) if kw.length() == 1 && kw.contains("on") => ()
          ("sort", [_]) if kw.is_empty() ||
            (kw.length() == 1 && kw.contains("desc")) => ()
          _ => fail("COMPILE_ERROR")
        }
        validate_node(Seq(args))
        validate_node(Dict(kw))
      }
      Bin(_, _, _) => fail("TOTALITY_VIOLATION")
      Call(name, args, kw) => {
        match (name, args) {
          ("cap", [_]) | ("branch", [_, _, _]) if kw.is_empty() => ()
          ("get", [_, Lit(String(key))]) if kw.is_empty() => {
            guard key != "" && !key.has_prefix("__") else {
              fail("AST_SANDBOX_VIOLATION")
            }
          }
          ("template", [Lit(String(s))]) =>
            ignore(render(s, kw.map((_, _) => @json.null)))
          ("q_extract", [_]) if kw.length() == 1 && kw.contains("schema") => ()
          (_, []) if name.split(".").count() == 2 => ()
          _ => fail("COMPILE_ERROR")
        }
        validate_node(Seq(args))
        validate_node(Dict(kw))
      }
    }
  }
  for (name, e) in steps {
    validate_node(e)
    defined[name] = true
  }
  { source, steps, }
}

///|
pub fn CompiledPlan::length(plan : CompiledPlan) -> Int32 {
  plan.steps.length()
}

///|
pub async fn Broker::execute_plan(
  b : Broker,
  plan : CompiledPlan,
  approval~ : String = "",
  idempotency_scope~ : String = "default",
  rollback_on_error~ : Bool = false,
  allow_raw_untrusted_return~ : Bool = false,
) -> Json {
  b.run(
    plan.source,
    approval~,
    idempotency_scope~,
    rollback_on_error~,
    allow_raw_untrusted_return~,
  )
}

///|
pub async fn Broker::evaluate_value_guards(
  b : Broker,
  guards : Array[Json],
  args : Json,
  egress~ : String = "internal_ops",
) -> Unit {
  b.guard_args(guards, args, egress~)
}

///|
pub fn safe_template_render(
  fmt : String,
  args : Map[String, Json],
) -> String raise {
  render(fmt, args)
}

///|
pub async fn discover_tools(target : Json) -> Array[Json] {
  arr(field(upstream(target, "tools/list", Json::empty_object()), "tools"))
}
