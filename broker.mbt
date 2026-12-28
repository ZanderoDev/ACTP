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
priv struct Label {
  level : Int32
  readers : Array[String]
}

///|
fn trusted() -> Label {
  { level: 0, readers: ["*"], }
}

///|
fn Label::allows(l : Label, p : String) -> Bool {
  l.readers.contains("*") || l.readers.contains(p)
}

///|
fn Label::join(l : Label, r : Label) -> Label {
  let readers = if l.readers.contains("*") {
    r.readers
  } else {
    l.readers.filter(x => r.allows(x))
  }
  { level: l.level.max(r.level), readers, }
}

///|
priv struct Value {
  data : Json
  label : Label
}

///|
priv struct Tool {
  guards : Array[Json]
  schema : Json
  summary : String
  risk : Int32
  output : Label
  egress : String
  compensate : (async (Json, Json) -> Unit)?
  invoke : async (Json) -> Json
}

///|
struct Broker {
  mut snapshot : Json
  mut policy : Json
  mut key : Bytes?
  mut ttl : UInt64
  mut store_name : String
  mut execution : @fs.File?
  mut lease : @fs.File?
  expires : Map[String, Json]
  strict_types : Bool
  max_rows : Int32
  max_sites : Int32
  fuse : Bool
  mut stage : String
  mut home : String
  mut scope : String
  mut revision : String
  mut requested : String
  caller : String
  tools : Map[String, Tool]
  heap : Map[String, Payload]
  mut closed : Bool
  mut spill : @fs.File?
  mut disk_bytes : Int32
  ram_limit : Int32
  disk_limit : Int32
  journal : Array[Write]
  regs : Array[String]
  cache : Map[String, (UInt64, Value)]
  pending : Map[String, Bool]
  approvals : Map[String, (String, UInt64)]
  mut bits : Double
  mut bytes : Int32
  mut busy : Bool
}

///|
pub fn Broker::new(
  caller~ : String = "internal_ops",
  strict_types~ : Bool = false,
  max_rows~ : Int32 = 250000,
  max_sites~ : Int32 = 128,
  fuse~ : Bool = false,
  ram_limit~ : Int32 = 16777216,
  disk_limit~ : Int32 = 67108864,
) -> Broker {
  {
    snapshot: Json::empty_object(),
    policy: Json::empty_object(),
    key: @env.rand(32),
    ttl: 0UL,
    store_name: "",
    execution: None,
    lease: None,
    expires: Map([]),
    strict_types,
    max_rows,
    max_sites,
    fuse,
    stage: "compile",
    home: "",
    scope: "",
    revision: "",
    requested: "",
    caller,
    tools: Map([]),
    heap: Map([]),
    closed: false,
    spill: None,
    disk_bytes: 0,
    ram_limit,
    disk_limit,
    journal: [],
    regs: [],
    cache: Map([]),
    pending: Map([]),
    approvals: Map([]),
    bits: 0.0,
    bytes: 0,
    busy: false,
  }
}

///|
pub fn Broker::register(
  b : Broker,
  name : String,
  handler : async (Json) -> Json,
  compensate? : async (Json, Json) -> Unit,
  guards~ : Array[Json] = [],
  schema~ : Json = Json::empty_object(),
  summary~ : String = "",
  risk~ : Int32 = 0,
  integrity~ : Int32 = 2,
  readers~ : Array[String] = ["*"],
  egress~ : String = "external",
) -> Unit raise {
  guard name.contains(".") &&
    name.split(".").all(x => name_ok(x.to_owned())) &&
    !b.tools.contains(name) &&
    risk >= 0 &&
    risk <= 2 &&
    integrity >= 0 &&
    integrity <= 2 else {
    fail("INVALID_TOOL")
  }
  b.tools[name] = {
    guards,
    compensate,
    schema,
    summary,
    risk,
    output: { level: integrity, readers, },
    egress,
    invoke: handler,
  }
}

///|
priv struct Execution {
  broker : Broker
  vars : Map[String, Value]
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
    guard i < a.length() && name_ok(k) else { fail("UNSAFE_TEMPLATE") }
    guard m.get(k) is Some(v) else { fail("TEMPLATE_KEY_ERROR") }
    count += 1
    guard count <= 32 else { fail("BUDGET_EXCEEDED") }
    buf.write_string(display(v))
    i += 1
  }
  out = buf.to_string()
  guard out.length() <= 65536 else { fail("BUDGET_EXCEEDED") }
  out
}

///|
fn Execution::extract(ctx : Execution, v : Json, schema : Json) -> Json raise {
  let text = display(v).to_lower()
  let out = Map([])
  let mut cost = 0.0
  for k, d in obj(schema) {
    guard k.trim().length() > 0 else { fail("UNSAFE_Q_SCHEMA") }
    match d {
      Array(options) if options.length() > 0 && options.length() <= 64 => {
        cost += @math.log2(options.length().max(2).to_double())
        out[k] = options[0]
        for x in options {
          if text.contains(display(x).to_lower()) {
            out[k] = x
            break
          }
        }
      }
      String("bool") => {
        cost += 1
        let yes = ["error", "crash", "true"].iter().any(x => text.contains(x)) &&
          !text.contains("no error") &&
          !text.contains("error: false") &&
          !text.contains("errors: none") &&
          !text.contains("errors: false")
        out[k] = @json.to_json(yes)
      }
      String("int") => {
        cost += 12
        let mut n = 0
        let mut found = false
        for c in text {
          if c.is_ascii_digit() {
            found = true
            n = (n * 10 + c.to_int() - 48).min(4095)
          } else if found {
            break
          }
        }
        out[k] = @json.to_json(n)
      }
      _ => fail("UNSAFE_Q_SCHEMA")
    }
  }
  guard cost <= 24 && cost + ctx.bits <= 36 else { fail("UNSAFE_Q_SCHEMA") }
  guard ctx.broker.bits + cost <= 128 else { fail("Q_ENTROPY_BUDGET_EXCEEDED") }
  ctx.bits += cost
  ctx.broker.bits += cost
  Json::object(out)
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
    if predicate(p, row) {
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
    Lit(v) => v
    Var(k) => {
      guard ctx.vars.get(k) is Some(x) else { fail("UNKNOWN_VARIABLE") }
      label = label.join(x.label)
      x.data
    }
    Seq(items) => {
      let a = []
      for item in items {
        let v = ctx.eval(item, pc)
        a.push(v.data)
        label = label.join(v.label)
      }
      Json::array(a)
    }
    Dict(items) => {
      let m = Map([])
      for k, item in items {
        let v = ctx.eval(item, pc)
        m[k] = v.data
        label = label.join(v.label)
      }
      Json::object(m)
    }
    Bin("|", Bin("|", base, Call("filter", [p], _)), Call("count", [], _)) if b.fuse => {
      let v = ctx.eval(base, pc)
      label = label.join(v.label)
      if v.data is Array(rows) {
        ctx.rows += rows.length()
        guard ctx.rows <= b.max_rows else { fail("BUDGET_EXCEEDED") }
        let mut count = 0
        for row in rows {
          ctx.scans += row.stringify().length()
          guard ctx.scans <= 4194304 else { fail("BUDGET_EXCEEDED") }
          if predicate(p, row) {
            count += 1
          }
        }
        ctx.rows += count
        guard ctx.rows <= b.max_rows else { fail("BUDGET_EXCEEDED") }
        @json.to_json(count)
      } else {
        pipe(ctx.filter_rows(v.data, p), "count", [], Map([]))
      }
    }
    Bin("|", left, Call(op, args, kw)) => {
      let v = ctx.eval(left, pc)
      label = label.join(v.label)
      if v.data is Array(rows) {
        ctx.rows += rows.length()
      }
      guard ctx.rows <= b.max_rows else { fail("BUDGET_EXCEEDED") }
      if op == "filter" && args is [p] && kw.is_empty() {
        ctx.filter_rows(v.data, p)
      } else {
        let a = ctx.eval(Seq(args), pc)
        let m = ctx.eval(Dict(kw), pc)
        label = label.join(a.label).join(m.label)
        pipe(v.data, op, arr(a.data), obj(m.data))
      }
    }
    Call("branch", [cond, l, r], kw) if kw.is_empty() => {
      let c = ctx.eval(cond, pc)
      return ctx.eval(if truth(c.data) { l } else { r }, pc.join(c.label))
    }
    Call("q_extract", [arg], kw) if kw.length() == 1 &&
      kw.get("schema") is Some(schema) => {
      let domain = literal(schema)
      let v = ctx.eval(arg, pc)
      label = pc.join({ level: v.label.level.min(1), readers: v.label.readers, })
      ctx.extract(v.data, domain)
    }
    Call(op, args, kw) => {
      let a = ctx.eval(Seq(args), pc)
      let m = ctx.eval(Dict(kw), pc)
      label = label.join(a.label).join(m.label)
      match (op, arr(a.data)) {
        ("get", [Object(o), String(k)]) if kw.is_empty() => {
          guard o.get(k) is Some(x) else { fail("KEY_ERROR") }
          x
        }
        ("cap", [String(k)]) if kw.is_empty() => {
          let x = b.resolve(k)
          label = label.join(x.label)
          x.data
        }
        ("template", [String(fmt)]) => render(fmt, obj(m.data)) |> Json::string
        (_, []) if b.tools.get(op) is Some(tool) => {
          guard label.allows(tool.egress) else {
            fail("IFC_CONFIDENTIALITY_BLOCK")
          }
          validate(tool.schema, m.data, 0)
          b.guard_args(tool.guards, m.data)
          let key = hash(canonical(@json.to_json((op, m.data))))
          let gated = tool.risk == 2 || label.level > 2 - tool.risk
          if gated {
            if b.home != "" {
              b.authorize(op, m.data, ctx.approval)
            } else {
              guard b.approvals.get(ctx.approval) is Some((expected, expiry)) &&
                expected == key &&
                expiry > @env.now() else {
                fail("APPROVAL_REQUIRED")
              }
              b.approvals.remove(ctx.approval)
            }
          }
          label = label.join(tool.output)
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
          let output = @async.with_timeout(10000, async fn() {
            (tool.invoke)(m.data)
          }) catch {
            Fault("SCHEMA_DRIFT") | Fault("UPSTREAM_TOOL_ERROR") as error => {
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
            if tool.compensate is Some(undo) {
              b.journal.push({ key, undo, args: m.data, result: output, })
            }
            b.cache[key] = (@env.now() + 60000UL, { data: output, label, })
            b.pending.remove(key)
          }
          if gated {
            b.finish(ctx.approval, "EXECUTED")
          }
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
) -> String raise {
  let token = "apr_" + random_id()
  b.approvals[token] = (
    hash(canonical(@json.to_json((name, args)))),
    @env.now() + 300000UL,
  )
  token
}

///|
async fn Broker::execute(b : Broker, plan : String, approval : String) -> Json {
  let ctx = {
    broker: b,
    vars: Map([]),
    approval,
    bits: 0.0,
    rows: 0,
    scans: 0,
  }
  let caps : Map[String, String] = Map([])
  b.stage = "compile"
  let steps = compile(plan)
  b.stage = "preflight"
  b.verify(steps)
  b.stage = "runtime"
  for (k, e) in steps {
    let v = ctx.eval(e, trusted())
    guard v.label.allows(b.caller) else {
      fail("IFC_TERMINAL_CONFIDENTIALITY_BLOCK")
    }
    let id = b.save(v)
    if k != "return" {
      ctx.vars[k] = v
      caps[k] = id
      continue
    }
    if !b.regs.contains(id) && b.regs.length() < 256 {
      b.regs.push(id)
    }
    let out : Json = { "ok": true }
    let m = obj(out)
    for i, h in b.regs {
      if h == id {
        m["reg"] = Json::string("$" + i.to_string())
        break
      }
    }
    let size = @utf8.encode(v.data.stringify()).length()
    if v.label.level == 2 || estimate_tokens(v.data) > 8000 {
      m["mode"] = "ref"
      m["fp"] = {
        "cap": Json::string(id),
        "bytes": @json.to_json(size),
        "storage": js(
          if b.heap[id] is Disk(_, _, _) {
            "disk_spill"
          } else {
            "ram"
          },
        ),
        "integrity": Json::string(
          ["TRUSTED", "ENDORSED", "UNTRUSTED"][v.label.level],
        ),
        "readers": @json.to_json(v.label.readers),
        "content_withheld": @json.to_json(v.label.level == 2),
      }
    } else {
      m["cap"] = Json::string(id)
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
) -> Json {
  if b.closed {
    return { "ok": false, "code": "CLOSED" }
  }
  if b.busy {
    return { "ok": false, "code": "SESSION_BUSY" }
  }
  b.journal.clear()
  b.expire()
  b.busy = true
  b.requested = ""
  defer {
    b.journal.clear()
    b.release_execution()
    b.busy = false
  }
  let response : Json = @async.with_timeout(
    30000,
    async fn() { b.execute(plan, approval) },
    error=Fault("EXECUTION_TIMEOUT"),
  ) catch {
    Fault("APPROVAL_REQUIRED") if b.requested != "" =>
      {
        "ok": false,
        "code": "APPROVAL_REQUIRED",
        "approval_id": js(b.requested),
      }
    Fault(code) =>
      { "ok": false, "code": Json::string(code), "stage": js(b.stage) }
    _ => { "ok": false, "code": "COMPILE_ERROR" }
  }
  if rollback_on_error && field(response, "ok") is False {
    b.rollback(response)
  }
  b.checkpoint()
  response
}
