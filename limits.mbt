///|
fn milliseconds(seconds : Double) -> Int32 {
  if !seconds.is_finite() || seconds <= 0 {
    return 0
  }
  (seconds * 1000).min(2147483647.0).to_int().max(1)
}

///|
fn[T] Broker::reject(b : Broker, code : String, message : String) -> T raise {
  b.detail = message
  fail(code)
}

///|
pub fn Broker::validate_options(b : Broker) -> Unit raise {
  for
    (name, cap) in [
      ("max_q_entropy_per_call", b.max_q_entropy_per_call),
      ("max_q_entropy_per_plan", b.max_q_entropy_per_plan),
      ("max_q_entropy_per_session", b.max_q_entropy_per_session),
    ] {
    guard cap.is_finite() && cap >= 0 else {
      b.reject(
        "INVALID_PARAMS",
        name + " must be a finite non-negative number.",
      )
    }
  }
  guard b.max_registers >= 0 && b.max_registers <= 256 else {
    b.reject("INVALID_PARAMS", "max_registers must be an integer in 0..256.")
  }
  guard b.max_sites >= 0 && b.max_pipeline_rows >= 0 else {
    fail("INVALID_PARAMS")
  }
}

///|
fn Broker::schema_cost(b : Broker, schema : Json) -> Double raise {
  for key, d in obj(schema) {
    guard !key.trim().is_empty() else {
      b.reject("UNSAFE_Q_SCHEMA", "Expected non-empty string field name.")
    }
    match d {
      Array(a) =>
        if a.is_empty() || a.length() > 64 {
          b.reject(
            "UNSAFE_Q_SCHEMA",
            "Enum '" + key + "' must have 1..64 finite values.",
          )
        }
      String("bool" | "int") => ()
      _ =>
        b.reject(
          "UNSAFE_Q_SCHEMA",
          "Free-text extraction disallowed in q_extract: '" + key + "'.",
        )
    }
  }
  let cost = entropy(schema, cap=1.0e30)
  guard cost <= b.max_q_entropy_per_call else {
    b.reject(
      "UNSAFE_Q_SCHEMA",
      "Schema entropy (" +
      decimal_seconds((cost * 10.0).round() / 10.0) +
      " bits) exceeds per-call cap (" +
      decimal_seconds(b.max_q_entropy_per_call) +
      ").",
    )
  }
  cost
}

///|
fn Broker::check_entropy(b : Broker, bits : Double) -> Unit raise {
  guard bits <= b.max_q_entropy_per_plan else {
    b.reject(
      "Q_ENTROPY_BUDGET_EXCEEDED",
      "Plan q_extract entropy (" +
      decimal_seconds((bits * 10.0).round() / 10.0) +
      ") exceeds " +
      decimal_seconds(b.max_q_entropy_per_plan) +
      ".",
    )
  }
  guard b.bits + bits <= b.max_q_entropy_per_session else {
    b.reject(
      "Q_ENTROPY_BUDGET_EXCEEDED",
      "Session q_extract entropy cap (" +
      decimal_seconds(b.max_q_entropy_per_session) +
      ") exceeded.",
    )
  }
}

///|
fn decimal_seconds(n : Double) -> String {
  let s = n.to_string()
  if s.contains_any(chars=".eE") {
    s
  } else {
    s + ".0"
  }
}

///|
async fn Broker::timed(
  b : Broker,
  op : String,
  action : async () -> Json,
) -> Json {
  let ms = milliseconds(b.handler_timeout_sec)
  if ms == 0 {
    return action()
  }
  @async.with_timeout(ms, action, error=Fault("HANDLER_TIMEOUT")) catch {
    Fault("HANDLER_TIMEOUT") =>
      b.reject(
        "HANDLER_TIMEOUT",
        "Operation '" +
        op +
        "' timed out after " +
        decimal_seconds(b.handler_timeout_sec) +
        "s.",
      )
    e => raise e
  }
}

///|
fn Broker::check_rows(b : Broker, data : Json, op : String) -> Unit raise {
  match data {
    Array(rows) if rows.length() > b.max_rows =>
      b.reject(
        "BUDGET_EXCEEDED",
        op +
        "() rows (" +
        rows.length().to_string() +
        ") exceed N_max=" +
        b.max_rows.to_string() +
        ".",
      )
    String(s) if s.char_length() > b.max_rows && lines(s).length() > b.max_rows =>
      b.reject(
        "BUDGET_EXCEEDED",
        op + "() lines exceed N_max=" + b.max_rows.to_string() + ".",
      )
    _ => ()
  }
}

///|
fn Execution::charge(ctx : Execution, count : Int32) -> Unit raise {
  guard count <= ctx.broker.max_pipeline_rows - ctx.rows else {
    ctx.broker.reject(
      "BUDGET_EXCEEDED", "Cumulative pipeline input limit exceeded.",
    )
  }
  ctx.rows += count
}

///|
fn Execution::consume(ctx : Execution, data : Json, op : String) -> Unit raise {
  ctx.broker.check_rows(data, op)
  ctx.charge(
    match data {
      Array(rows) => rows.length()
      Object(m) => m.length()
      String(s) => lines(s).length()
      _ => 0
    },
  )
}

///|
fn Broker::failure(b : Broker, code : String) -> Json raise {
  let out : Json = { "ok": false, "code": js(code), "stage": js(b.stage) }
  let fields = obj(out)
  if code == "UNKNOWN_TOOL" && b.missing_tool != "" && !b.tools.is_empty() {
    fields["suggestions"] = @json.to_json(b.suggest_tools(b.missing_tool))
  }
  if code == "REGISTER_LIMIT_EXCEEDED" {
    fields["error"] = js(
      "Session register limit (" +
      b.max_registers.to_string() +
      ") exhausted; silent eviction is disallowed.",
    )
    fields["rolled_back"] = []
    fields["rollback_errors"] = []
    return out
  }
  if b.stage == "preflight" {
    fields["side_effects"] = 0
  }
  if b.stage == "runtime" {
    fields["failed_step_index"] = @json.to_json(b.failed_step)
    fields["completed_caps"] = Json::object(b.completed.copy())
    fields["rolled_back"] = []
    fields["recoverable"] = Json::boolean(
      !b.wrote &&
      !["EXECUTION_OUTCOME_UNKNOWN", "CACHED_RESULT_UNAVAILABLE"].contains(code),
    )
  }
  let msg = match code {
    "EXECUTION_TIMEOUT" =>
      "Plan execution exceeded " +
      decimal_seconds(b.plan_timeout_sec) +
      "s timeout."
    "SECURITY_RUG_PULL_DETECTED" =>
      "Upstream definition changed. Review before sync."
    _ => b.detail
  }
  if msg != "" {
    fields["error"] = js(msg)
  }
  out
}
