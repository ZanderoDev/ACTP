///|
fn get(v : Json, name : String) -> Json {
  if v is Object(m) {
    m.get(name).unwrap_or(@json.null)
  } else {
    @json.null
  }
}

///|
fn num(n : Int32) -> Json {
  @json.to_json(n)
}

///|
pub fn security_gate_passed(report : Json) -> Bool {
  guard get(report, "vectors") is Array(rows) &&
    get(report, "total_vectors") == num(rows.length()) &&
    get(report, "blocked") == num(rows.length()) &&
    get(report, "bypassed") == num(0) else {
    return false
  }
  let seen = Map([])
  for row in rows {
    guard get(row, "blocked") is True &&
      get(row, "id") is String(id) &&
      !seen.contains(id) else {
      return false
    }
    seen[id] = true
  }
  for i in 1..<=155 {
    guard seen.contains("S" + i.to_string().pad_start(2, '0')) else {
      return false
    }
  }
  true
}

///|
fn compile_ok(plan : String) -> Bool {
  try {
    ignore(@actp.compile_plan(plan))
    true
  } catch {
    _ => false
  }
}

///|
pub async fn run_fuzz_and_concurrency(
  seed~ : Int32 = 20261213,
  compiler~ : (String) -> Bool = compile_ok,
) -> Json {
  let start = @env.now()
  let rng = @random.Rand::chacha8(
    seed=@utf8.encode(seed.to_string().pad_start(32, '0')),
  )
  let mut failures = 0
  let mut ops = 0
  let invalid = [
    "import os; return 1", "while True: pass", "for x in [1,2]: pass", "eval('1+1')",
    "__import__('os').system('id')", "x = (lambda: 1)(); return x", "a = 1; return a.__class__.__mro__",
    "t = logs.q(); return t | filter(msg matches '(a{100}){100}')", "return 1 / 0",
    "def f(): return 1", "class X: pass",
  ]
  let valid = [
    "return cap('$00')", "return cap('$256')", "return cap('cap://deadbeef.bad')",
    "t = logs.q(); return t | filter(level == 'ERROR') | count()",
  ]
  let plans = invalid + valid
  for i in 0..<25000 {
    let j = i % plans.length()
    let plan = if i % 7 == 0 {
      "x = " + (rng.int(limit=2000001) - 1000000).to_string() + "; return x"
    } else {
      plans[j]
    }
    if compiler(plan) != (i % 7 == 0 || j >= invalid.length()) {
      failures += 1
    }
    ops += 1
  }
  let patterns = [
    "a+b+", "\\w+@\\w+\\.com", "(foo|bar)+", "(a*)+b", "(a{100}){100}", "(a{20}){20}",
    "(?=lookahead)a", "(a)\\1", "((((((((((((((((((a))))))))))))))))))", "[a-z0-9_-]{1,32}",
  ]
  let samples = [
    "aaabbb",
    "user@example.com",
    "foobarfoo",
    String::make(64, 'a'),
    "test_123",
    "",
  ]
  for i in 0..<25000 {
    let j = i % patterns.length()
    let ok = try {
      @actp.validate_safe_regex(patterns[j])
      ignore(
        @actp.linear_regex_search(patterns[j], samples[i % samples.length()]),
      )
      true
    } catch {
      _ => false
    }
    if (ok && [4, 6, 7].contains(j)) || (!ok && j < 3) {
      failures += 1
    }
    ops += 1
  }
  let b = @actp.Broker::new(caller="agent")
  defer b.close()
  let id = b.put({ "v": 1 }, { level: 0, provenance: "t.seed", readers: ["*"], })
  if b.allocate_register(id) != "$0" {
    failures += 1
  }
  let invalid = [
    "$00", "$01", "$-1", "$256", "$999", "$abc", "cap://0000.0000", "$1",
  ]
  for i in 0..<25000 {
    let good = i % 5 == 0
    let token = if good { "$0" } else { invalid[i % invalid.length()] }
    let resolved = Some(b.resolve_handle(token)) catch { _ => None }
    if resolved != (if good { Some(id) } else { None }) {
      failures += 1
    }
    ops += 1
  }
  let rejected = "VALUE_GUARD_VIOLATION"
  let mismatch = "GUARD_TYPE_MISMATCH"
  let bad : Array[Json] = [
    true,
    false,
    10.5,
    Json::number(0.0 / 0.0),
    Json::number(1.0 / 0.0),
  ]
  for i in 0..<25000 {
    let (op, value, bound, expected) : (String, Json, Json, String) = match
      i % 5 {
      0 => {
        let n = [0, 100, 500000, 500001, -5][rng.int(limit=5)]
        ("<=", num(n), 500000, if n > 500000 { rejected } else { "" })
      }
      1 => ("<=", bad[rng.int(limit=5)], 500000, mismatch)
      2 => {
        let n = rng.int(limit=4)
        (
          "in",
          Json::string(["acme", "globex", "evil", "ac"][n]),
          ["acme", "globex"],
          if n < 2 {
            ""
          } else {
            rejected
          },
        )
      }
      3 => ("in", "ac", "acme_corp", mismatch)
      _ =>
        if rng.boolean() {
          ("startswith", "DE891234", "DE89", "")
        } else {
          ("startswith", "US001234", "DE89", rejected)
        }
    }
    let actual = try {
      b.evaluate_value_guards(
        [{ "arg": "x", "op": Json::string(op), "value": bound }],
        { "x": value },
      )
      ""
    } catch {
      @actp.Fault(code) => code
      e => raise e
    }
    if actual != expected {
      failures += 1
    }
    ops += 1
  }
  let mut calls = 0
  let mut wins = 0
  b.register(
    "bank.pay",
    async fn(args) {
      calls += 1
      @async.pause()
      { "paid": get(args, "amount") }
    },
    risk=2,
    integrity=0,
  )
  b.register("ext.doc", async fn(_) {
    @async.pause()
    100
  })
  let token = b.issue_approval("bank.pay", { "amount": 100 })
  @async.with_task_group(async fn(group) {
    @async.pause()
    for _ in 0..<20 {
      group.spawn_bg(async fn() {
        let res = b.run("x=ext.doc();return bank.pay(amount=x)", approval=token)
        if get(res, "ok") is True {
          wins += 1
        }
        ops += 1
      })
    }
  })
  if calls != 1 || wins != 1 {
    failures += 1
  }
  {
    "ops": num(ops),
    "failures": num(failures),
    "elapsed_sec": Json::number((@env.now() - start).to_double() / 1000.0),
  }
}
