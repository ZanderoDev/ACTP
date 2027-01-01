///|
fn hash(s : String) -> String {
  @hex.encode(@sha256.sum256(@utf8.encode(s)))
}

///|
fn random_id() -> String raise {
  guard @env.rand(32) is Some(b) else { fail("RANDOM_UNAVAILABLE") }
  @hex.encode(b)
}

///|
pub(all) struct Label {
  provenance : String
  level : Int32
  readers : Array[String]
}

///|
fn trusted() -> Label {
  { provenance: "root", level: 0, readers: ["*"], }
}

///|
pub fn Label::allows(l : Label, p : String) -> Bool {
  l.readers.contains("*") || l.readers.contains(p)
}

///|
pub fn Label::join(l : Label, r : Label) -> Label {
  let readers = if l.readers.contains("*") {
    r.readers
  } else {
    l.readers.filter(x => r.allows(x))
  }
  let provenance = if l.provenance == "root" {
    r.provenance
  } else if r.provenance == "root" {
    l.provenance
  } else {
    hash("join|" + l.provenance + "|" + r.provenance)[:16].to_owned()
  }
  { provenance, level: l.level.max(r.level), readers, }
}

///|
pub(all) struct Value {
  data : Json
  label : Label
}

///|
priv struct Tool {
  guards : Array[Json]
  param_limits : Map[String, Int32]
  schema : Json
  summary : String
  return_type : String
  untrusted_metadata : Bool
  execution_source : String
  risk : Int32
  output : Label
  egress : String
  compensate : (async (Json, Json) -> Unit)?
  invoke : async (Json) -> Json
}

///|
struct Broker {
  extractor : (async (Json, Json) -> Json)?
  scorer : ((String, Array[String]) -> Map[String, Double])?
  mut snapshot : Json
  mut policy : Json
  mut key : Bytes?
  mut ttl : UInt64
  mut sid : String
  mut store_name : String
  mut execution : @fs.File?
  mut lease : @fs.File?
  expires : Map[String, Json]
  strict_types : Bool
  max_rows : Int32
  max_join_rows : Int32
  max_pipeline_rows : Int32
  inline_cap_tokens : Int32
  max_regex_scan_chars : Int32
  max_q_entropy_per_call : Double
  max_q_entropy_per_plan : Double
  max_q_entropy_per_session : Double
  plan_timeout_sec : Double
  handler_timeout_sec : Double
  mut detail : String
  mut failed_step : Int32
  mut wrote : Bool
  completed : Map[String, Json]
  cap_labels : Map[String, Label]
  mut backend : String
  max_registers : Int32
  strict_registers : Bool
  max_sites : Int32
  fuse : Bool
  mut stage : String
  mut home : String
  mut scope : String
  mut revision : String
  mut reservation : String
  mut missing_tool : String
  mut requested : String
  caller : String
  tools : Map[String, Tool]
  pins : Map[String, Int32]
  heap : Map[String, Payload]
  mut closed : Bool
  mut spill_events : Int32
  mut dedup_hits : Int32
  mut spill : @fs.File?
  mut disk_bytes : Int32
  ram_limit : Int32
  disk_limit : Int32
  journal : Array[Write]
  regs : Array[String]
  cache : Map[String, (UInt64, Value)]
  pending : Map[String, Bool]
  approvals : Map[String, (String, UInt64, String)]
  mut plans : Int32
  mut rejects : Int32
  mut q_calls : Int32
  mut q_in : Int32
  mut q_out : Int32
  mut bits : Double
  mut bytes : Int32
  mut cache_hits : Int32
  mut busy : Bool
  unavailable : Map[String, Bool]
  mut tainted : Bool
  mut last_use : UInt64
}

///|
pub fn Broker::new(
  caller~ : String = "internal_ops",
  extractor? : async (Json, Json) -> Json,
  scorer? : (String, Array[String]) -> Map[String, Double],
  strict_types~ : Bool = false,
  max_rows~ : Int32 = 100000,
  max_join_rows~ : Int32 = 50000,
  max_pipeline_rows~ : Int32 = 2147483647,
  inline_cap_tokens~ : Int32 = 8000,
  max_regex_scan_chars~ : Int32 = 65536,
  max_q_entropy_per_call~ : Double = 24.0,
  max_q_entropy_per_plan~ : Double = 36.0,
  max_q_entropy_per_session~ : Double = 128.0,
  plan_timeout_sec~ : Double = 5.0,
  handler_timeout_sec~ : Double = 10.0,
  session_id~ : String = "",
  session_secret? : Bytes,
  max_registers~ : Int32 = 256,
  strict_registers~ : Bool = false,
  max_sites~ : Int32 = 2147483647,
  fuse~ : Bool = false,
  ram_limit~ : Int32 = 2097152,
  disk_limit~ : Int32 = 20971520,
) -> Broker {
  {
    extractor,
    scorer,
    snapshot: Json::empty_object(),
    policy: Json::empty_object(),
    key: match session_secret {
      Some(s) if s.length() > 0 => Some(s)
      _ => @env.rand(32)
    },
    ttl: 0UL,
    sid: if session_id != "" {
      session_id
    } else if @env.rand(6) is Some(bytes) {
      "sess_" + @hex.encode(bytes)
    } else {
      ""
    },
    store_name: "",
    execution: None,
    lease: None,
    expires: Map([]),
    strict_types,
    max_rows,
    max_join_rows,
    max_pipeline_rows,
    inline_cap_tokens,
    max_regex_scan_chars,
    max_q_entropy_per_call,
    max_q_entropy_per_plan,
    max_q_entropy_per_session,
    plan_timeout_sec,
    handler_timeout_sec,
    detail: "",
    failed_step: 0,
    completed: Map([]),
    cap_labels: Map([]),
    wrote: false,
    backend: "",
    max_registers,
    strict_registers,
    max_sites,
    fuse,
    stage: "compile",
    home: "",
    scope: "",
    revision: "",
    reservation: "",
    missing_tool: "",
    requested: "",
    caller,
    tools: Map([]),
    pins: Map([]),
    heap: Map([]),
    closed: false,
    spill_events: 0,
    dedup_hits: 0,
    spill: None,
    disk_bytes: 0,
    ram_limit,
    disk_limit,
    journal: [],
    regs: [],
    cache: Map([]),
    pending: Map([]),
    approvals: Map([]),
    plans: 0,
    rejects: 0,
    q_calls: 0,
    q_in: 0,
    q_out: 0,
    bits: 0.0,
    bytes: 0,
    cache_hits: 0,
    busy: false,
    unavailable: Map([]),
    tainted: false,
    last_use: @env.now(),
  }
}

///|
pub fn Broker::register(
  b : Broker,
  name : String,
  handler : async (Json) -> Json,
  allow_overwrite~ : Bool = false,
  compensate? : async (Json, Json) -> Unit,
  guards~ : Array[Json] = [],
  param_limits~ : Map[String, Int32] = Map([]),
  schema~ : Json = Json::empty_object(),
  summary~ : String = "",
  return_type~ : String = "obj",
  untrusted_metadata~ : Bool = false,
  execution_source~ : String = "",
  risk~ : Int32 = 0,
  integrity~ : Int32 = 2,
  readers~ : Array[String] = ["*"],
  egress~ : String = "external",
) -> Unit raise {
  guard name.split(".").count() == 2 &&
    name.split(".").all(x => name_ok(x.to_owned())) else {
    fail("INVALID_TOOL_NAME")
  }
  guard !name.to_lower().has_prefix("actp.") else { fail("RESERVED_NAMESPACE") }
  guard !b.tools.contains(name) || allow_overwrite else {
    b.reject(
      "TOOL_COLLISION",
      "Tool '" +
      name +
      "' is already registered. Pass allow_overwrite=True to replace it.",
    )
  }
  guard risk >= 0 && risk <= 2 && integrity >= 0 && integrity <= 2 else {
    fail("INVALID_TOOL")
  }
  guard schema is Object(props) else { fail("SCHEMA_VIOLATION") }
  let schema = parse_json(Json::object(props).stringify())
  if !obj(schema).contains("properties") {
    obj(schema)["properties"] = Json::empty_object()
  }
  ignore(schema_nodes(schema)) catch {
    _ => fail("SCHEMA_VIOLATION")
  }
  b.tools[name] = {
    guards,
    param_limits,
    compensate,
    schema,
    summary,
    return_type,
    untrusted_metadata,
    execution_source,
    risk,
    output: { provenance: "tool:" + name, level: integrity, readers, },
    egress,
    invoke: handler,
  }
}

///|
priv struct Execution {
  broker : Broker
  vars : Map[String, Value]
  idempotency_scope : String
  regex_left : Ref[Int32]
  approval : String
  mut bits : Double
  mut rows : Int32
  mut scans : Int32
}

///|
fn render(fmt : String, m : Map[String, Json]) -> String raise {
  let a = fmt.to_array()
  let mut i = 0
  let mut out = ""
  let mut count = 0
  let buf = StringBuilder()
  while i < a.length() {
    let c = a[i]
    i += 1
    if c != '{' && c != '}' {
      buf.write_char(c)
      continue
    }
    if a.get(i) == Some(c) {
      buf.write_char(c)
      i += 1
      continue
    }
    guard c == '{' else { fail("UNSAFE_TEMPLATE") }
    let start = i
    while i < a.length() && a[i] != '}' {
      i += 1
    }
    let k = String::from_array(a[start:i])
    guard i < a.length() && !k.contains("{") else {
      diagnostic("UNSAFE_TEMPLATE", "Unbalanced or nested template braces.")
    }
    guard name_ok(k) else {
      diagnostic("UNSAFE_TEMPLATE", "Expected a simple placeholder name.")
    }
    guard m.get(k) is Some(v) else {
      diagnostic("TEMPLATE_KEY_ERROR", "Missing template variable '" + k + "'.")
    }
    count += 1
    guard count <= 32 else {
      diagnostic(
        "BUDGET_EXCEEDED", "template() permits at most 32 placeholders.",
      )
    }
    buf.write_string(display(v))
    i += 1
  }
  out = buf.to_string()
  guard out.length() <= 65536 else { fail("BUDGET_EXCEEDED") }
  out
}

///|
fn truth(v : Json) -> Bool {
  match v {
    Null | False => false
    Number(n, ..) => n != 0
    String(s) => s != ""
    Array(a) => !a.is_empty()
    Object(m) => !m.is_empty()
    _ => true
  }
}

///|
fn Execution::filter_rows(ctx : Execution, v : Json, p : Expr) -> Json raise {
  let a = if v is String(s) {
    lines(s).map(x => Json::string(x))
  } else {
    arr(v)
  }
  let rows = []
  for row in a {
    ctx.scans += row.stringify().length()
    guard ctx.scans <= 4194304 else { fail("BUDGET_EXCEEDED") }
    if predicate(p, row, budget=ctx.regex_left) {
      rows.push(row)
    }
  }
  if v is String(_) {
    Json::string(
      rows.map(display).join("\n") +
      (if rows.last() == Some(js("")) { "\n" } else { "" }),
    )
  } else {
    Json::array(rows)
  }
}

///|
async fn Execution::eval(ctx : Execution, e : Expr, pc : Label) -> Value {
  let b = ctx.broker
  let mut label = pc
  let data = match e {
    Lit(v) => {
      label = { ..pc, provenance: "lit", }
      v
    }
    Var(k) => {
      guard ctx.vars.get(k) is Some(x) else { fail("UNKNOWN_VARIABLE") }
      label = label.join(x.label)
      x.data
    }
    Seq(items) => {
      let a = []
      let parts = []
      for item in items {
        let v = ctx.eval(item, pc)
        a.push(v.data)
        parts.push(v.label)
      }
      label = pc.join(Label::combine(parts, "seq"))
      Json::array(a)
    }
    Dict(items) => {
      let m = Map([])
      let parts = []
      for k, item in items {
        let v = ctx.eval(item, pc)
        m[k] = v.data
        parts.push({ ..trusted(), provenance: "lit", })
        parts.push(v.label)
      }
      label = pc.join(Label::combine(parts, "dict"))
      Json::object(m)
    }
    Bin("|", Bin("|", base, Call("filter", [p], _)), Call("count", [], _)) if b.fuse => {
      let v = ctx.eval(base, pc)
      label = label.join(v.label)
      if v.data is Array(rows) {
        ctx.consume(v.data, "filter")
        let mut count = 0
        for row in rows {
          ctx.scans += row.stringify().length()
          guard ctx.scans <= 4194304 else { fail("BUDGET_EXCEEDED") }
          if predicate(p, row, budget=ctx.regex_left) {
            count += 1
          }
        }
        ctx.charge(count)
        @json.to_json(count)
      } else {
        ctx.consume(v.data, "filter")
        let result = ctx.filter_rows(v.data, p)
        ctx.consume(result, "count")
        pipe(result, "count", [], Map([]))
      }
    }
    Bin("|", left, Call(op, args, kw)) => {
      let v = ctx.eval(left, pc)
      label = label.join(v.label)
      ctx.consume(v.data, op)
      if op == "filter" && args is [p] && kw.is_empty() {
        ctx.filter_rows(v.data, p)
      } else {
        let inputs = [v.label]
        let positional = []
        for expr in args {
          let item = ctx.eval(expr, pc)
          inputs.push(item.label)
          positional.push(item.data)
        }
        if op == "join" && positional is [Array(right)] {
          ctx.consume(Json::array(right), "join_rhs")
        }
        let values = Map([])
        for k, expr in kw {
          let item = ctx.eval(expr, pc)
          inputs.push(item.label)
          values[k] = item.data
        }
        if inputs.length() > 1 {
          label = Label::combine(inputs, op)
        }
        pipe(v.data, op, positional, values, broker=b)
      }
    }
    Call("branch", [cond, l, r], kw) if kw.is_empty() => {
      let c = ctx.eval(cond, pc)
      let result = ctx.eval(if truth(c.data) { l } else { r }, pc.join(c.label))
      label = Label::combine([c.label, result.label], "branch")
      result.data
    }
    Call("q_extract", [arg], kw) if kw.length() == 1 &&
      kw.get("schema") is Some(schema) => {
      let domain = literal(schema)
      let v = ctx.eval(arg, pc)
      label = pc.join({
        provenance: hash("q_extract|" + v.label.provenance)[:16].to_owned(),
        level: v.label.level.min(1),
        readers: v.label.readers,
      })
      let value = ctx.extract(v.data, domain)
      b.q_in += estimate_tokens(v.data) + estimate_tokens(domain) + 60
      b.q_out += estimate_tokens(value)
      value
    }
    Call("get", [target, Lit(String(k))], kw) if kw.is_empty() => {
      let v = ctx.eval(target, pc)
      label = v.label
      guard v.data is Object(o) else {
        b.reject("TYPE_ERROR", "get(obj, 'key') expects a JSON object (dict).")
      }
      guard o.get(k) is Some(value) else {
        b.reject("KEY_ERROR", "Key '" + k + "' not found in object.")
      }
      value
    }
    Call(op, args, kw) => {
      let op = b.resolve_name(op)
      let a = ctx.eval(Seq(args), pc)
      let values = Map([])
      let labels = Map([])
      let mut combined = pc
      for k, expr in kw {
        let item = ctx.eval(expr, pc)
        values[k] = item.data
        labels[k] = item.label
        combined = combined.join(item.label)
      }
      let m : Value = { data: Json::object(values), label: combined, }
      label = label.join(a.label).join(m.label)
      match (op, arr(a.data)) {
        ("cap", [String(k)]) if kw.is_empty() => {
          let x = b.resolve(k)
          label = pc.join(x.label)
          x.data
        }
        ("template", [String(fmt)]) => {
          let parts : Array[Label] = [{ ..pc, provenance: "lit", }]
          parts.append(labels.values().collect())
          label = Label::combine(parts, "template")
          render(fmt, obj(m.data)) |> Json::string
        }
        (_, []) if b.tools.get(op) is Some(tool) => {
          guard label.allows(tool.egress) else {
            fail("IFC_CONFIDENTIALITY_BLOCK")
          }
          validate(tool.schema, m.data, 0)
          b.guard_args(tool.guards, m.data, egress=tool.egress)
          let blocked = b.requires_approval(tool, pc, labels)
          let target = ctx.approval != "" &&
            (
              b.home != "" ||
              (b.approvals.get(ctx.approval) is Some((_, _, n)) && n == op)
            )
          if blocked && !target {
            fail("IFC_INTEGRITY_BLOCK")
          }
          if tool.risk == 2 && b.tainted && b.home == "" && !target {
            fail("IFC_CONTROL_PLANE_BLOCK")
          }
          let identity = hash(canonical(@json.to_json((op, m.data))))
          let source = field(
            b.snapshot,
            op.split(".").next().unwrap_or("").to_owned(),
          )
          let key = hash(
            canonical(
              @json.to_json(
                (
                  b.sid,
                  ctx.idempotency_scope,
                  identity,
                  tool.execution_source,
                  text(source, "source_id"),
                  label.level,
                  label.readers,
                  labels.map((_, v) => (v.level, v.readers)),
                ),
              ),
            ),
          )
          if b.unavailable.contains(key) {
            fail("CACHED_RESULT_UNAVAILABLE")
          }
          if b.home == "" &&
            ctx.approval == "" &&
            tool.risk > 0 &&
            b.cache.get(key) is Some((expiry, cached)) &&
            expiry > @env.now() {
            b.cache_hits += 1
            return {
              data: cached.data,
              label: label.join(tool.output).join(cached.label),
            }
          }
          let gated = (b.home != "" && tool.risk == 2) ||
            (b.home == "" && target) ||
            blocked
          if gated {
            if b.home != "" {
              b.authorize(op, m.data, ctx.approval)
            } else {
              guard b.approvals.get(ctx.approval) is Some((expected, expiry, _)) &&
                expected == identity &&
                expiry > @env.now() else {
                fail("APPROVAL_REQUIRED")
              }
              b.approvals.remove(ctx.approval)
            }
          }
          let rt_pc = Label::combine(
            [{ ..trusted(), provenance: "rt_pc_root", }],
            "rt_pc",
          ).join(pc)
          let inputs = [tool.output, rt_pc]
          inputs.append(labels.values().collect())
          label = Label::combine(inputs, op)
          if tool.risk > 0 {
            if b.pending.contains(key) {
              if gated {
                b.finish(ctx.approval, "UNKNOWN")
              }
              fail("EXECUTION_OUTCOME_UNKNOWN")
            }
            if b.cache.get(key) is Some((expiry, v)) && expiry > @env.now() {
              if gated {
                b.finish(ctx.approval, "EXECUTED")
              }
              return { data: v.data, label: label.join(v.label), }
            }
            b.pending[key] = true
          }
          let output = b.timed(op, async fn() { (tool.invoke)(m.data) }) catch {
            Fault("HANDLER_TIMEOUT") as err => {
              if gated {
                b.finish(ctx.approval, "UNKNOWN")
              }
              raise err
            }
            Fault("SECURITY_RUG_PULL_DETECTED")
            | Fault("UPSTREAM_TOOL_ERROR") as error => {
              b.pending.remove(key)
              if gated {
                b.finish(ctx.approval, "FAILED")
              }
              raise error
            }
            _ => {
              if gated {
                b.finish(ctx.approval, "UNKNOWN")
              }
              fail(
                if tool.risk > 0 {
                  "EXECUTION_OUTCOME_UNKNOWN"
                } else {
                  "HANDLER_ERROR"
                },
              )
            }
          }
          if tool.risk > 0 {
            b.wrote = true
            if tool.compensate is Some(undo) {
              b.journal.push({
                name: op,
                key,
                undo,
                args: m.data,
                result: output,
              })
            }
          }
          validate_tree(output, 0) catch {
            _ => {
              if tool.risk > 0 {
                b.pending.remove(key)
                b.unavailable[key] = true
                if gated {
                  b.finish(ctx.approval, "UNKNOWN")
                }
              }
              fail("INVALID_TOOL_OUTPUT")
            }
          }
          if tool.risk > 0 {
            b.unavailable[key] = true
            b.pending.remove(key)
            b.check_rows(output, op)
            ignore(b.save({ data: output, label, }))
            b.unavailable.remove(key)
            if b.cache.length() >= 1024 && b.cache.keys().next() is Some(old) {
              b.cache.remove(old)
            }
            b.cache[key] = (@env.now() + 3600000UL, { data: output, label, })
            b.pending.remove(key)
          }
          if gated {
            b.finish(ctx.approval, "EXECUTED")
          }
          b.check_rows(output, op)
          output
        }
        _ => fail("UNKNOWN_TOOL")
      }
    }
    _ => fail("COMPILE_ERROR")
  }
  { data, label, }
}

///|
pub fn Broker::issue_approval(
  b : Broker,
  name : String,
  args : Json,
  ttl_sec~ : Double = 300.0,
) -> String raise {
  guard ttl_sec.is_finite() else { fail("INVALID_PARAMS") }
  guard b.key is Some(key) else { fail("RANDOM_UNAVAILABLE") }
  let payload = ascii_json(cas_json({ "tool": js(name), "args": args }))
  let digest = @hex.encode(@hmac.sum(Sha256, key~, @utf8.encode(payload)))
  let token = "appr_" +
    random_id()[:16].to_owned() +
    "_" +
    digest[:16].to_owned()
  for id in b.approvals.keys().collect() {
    if b.approvals[id].1 < @env.now() {
      b.approvals.remove(id)
    }
  }
  b.approvals[token] = (
    hash(canonical(@json.to_json((name, args)))),
    @env.now() + milliseconds(ttl_sec).to_uint64(),
    name,
  )
  token
}

///|
async fn Broker::execute(
  b : Broker,
  plan : String,
  approval : String,
  raw : Bool,
  idempotency_scope : String,
) -> Json {
  let ctx = {
    broker: b,
    vars: Map([]),
    idempotency_scope,
    regex_left: Ref(b.max_regex_scan_chars),
    approval,
    bits: 0.0,
    rows: 0,
    scans: 0,
  }
  let caps = b.completed
  b.stage = "preflight"
  b.validate_options()
  let steps = compile(plan)
  b.stage = "preflight"
  b.verify(steps)
  b.preflight_caps(steps)
  let authorized = if b.home != "" && approval != "" {
    field(read_state(b.home, "approvals"), approval)
  } else {
    @json.null
  }
  b.check_flows(steps, approval, authorized)
  b.stage = "runtime"
  for idx, (k, e) in steps {
    b.failed_step = idx
    let v = ctx.eval(e, trusted())
    guard v.label.allows(b.caller) else {
      fail("IFC_TERMINAL_CONFIDENTIALITY_BLOCK")
    }
    b.check_rows(v.data, k)
    let id = b.save(v)
    if k != "return" {
      ctx.vars[k] = v
      caps[k] = js(id)
      continue
    }
    if !b.regs.contains(id) && b.regs.length() < b.max_registers {
      b.regs.push(id)
    }
    let out : Json = { "ok": true }
    let m = obj(out)
    if !b.regs.contains(id) {
      if b.strict_registers {
        fail("REGISTER_LIMIT_EXCEEDED")
      }
      m["register_exhausted"] = true
    }
    for i, h in b.regs {
      if h == id {
        m["reg"] = Json::string("$" + i.to_string())
        break
      }
    }
    let inline = estimate_tokens(v.data) <= b.inline_cap_tokens
    if raw && v.label.level == 2 {
      b.tainted = true
      m["control_plane_taint"] = "UNTRUSTED"
      m["mode"] = "raw_tainted_return"
      m["cap"] = js(id)
      m["val"] = if inline {
        v.data
      } else {
        js(
          String::from_array(python_display(v.data).iter().take(500).collect()),
        )
      }
    } else if v.label.level == 2 || !inline {
      m["mode"] = "ref"
      let fp = b.fingerprint(id, v)
      if m.get("reg") is Some(reg) {
        obj(fp)["reg"] = reg
      }
      m["fp"] = fp
    } else {
      m["cap"] = js(id)
      m["val"] = v.data
    }
    return out
  }
  { "ok": true, "completed_caps": @json.to_json(caps) }
}

///|
pub async fn Broker::run(
  b : Broker,
  plan : String,
  approval~ : String = "",
  rollback_on_error~ : Bool = false,
  idempotency_scope~ : String = "default",
  allow_raw_untrusted_return~ : Bool = false,
) -> Json {
  if b.closed {
    return { "ok": false, "code": "CLOSED" }
  }
  if b.busy {
    return { "ok": false, "code": "SESSION_BUSY" }
  }
  b.journal.clear()
  b.cache_hits = 0
  b.plans += 1
  b.busy = true
  b.missing_tool = ""
  b.requested = ""
  b.detail = ""
  b.completed.clear()
  b.cap_labels.clear()
  b.failed_step = 0
  b.wrote = false
  defer {
    b.journal.clear()
    b.release_execution()
    b.busy = false
  }
  b.expire()
  if approval != "" && b.home != "" && use_queue(b.home) {
    b.reserve(approval) catch {
      Fault("INVALID_APPROVAL") =>
        return {
          "ok": false,
          "code": "INVALID_APPROVAL",
          "stage": "preflight",
          "side_effects": 0,
        }
      e => raise e
    }
  }
  defer @async.protect_from_cancel(async fn() {
    b.release_reservation(approval) catch {
      _ => ()
    }
  })
  let response : Json = @async.with_timeout(
    milliseconds(b.plan_timeout_sec).max(1),
    async fn() {
      if milliseconds(b.plan_timeout_sec) == 0 {
        b.stage = "runtime"
        fail("EXECUTION_TIMEOUT")
      }
      b.execute(
        plan,
        approval,
        allow_raw_untrusted_return,
        if idempotency_scope == "" {
          "default"
        } else {
          idempotency_scope
        },
      )
    },
    error=Fault("EXECUTION_TIMEOUT"),
  ) catch {
    Fault("APPROVAL_REQUIRED") if b.requested != "" =>
      {
        "ok": false,
        "code": "APPROVAL_REQUIRED",
        "approval_id": js(b.requested),
      }
    Diagnostic(code, message) => {
      b.detail = message
      b.failure(code)
    }
    Fault(code) => b.failure(code)
    _ => b.failure("COMPILE_ERROR")
  }
  if b.stage == "preflight" && field(response, "ok") is False {
    b.rejects += 1
  }
  if rollback_on_error && field(response, "ok") is False {
    b.rollback(response)
  }
  if b.cache_hits > 0 {
    obj(response)["cache_hits"] = @json.to_json(b.cache_hits)
  }
  b.checkpoint()
  response
}
