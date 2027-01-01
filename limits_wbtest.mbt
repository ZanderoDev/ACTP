///|
async test "reference defaults and independent row bounds" {
  let b = Broker::new(max_rows=3, max_join_rows=1)
  defer b.close()
  assert_eq((b.ram_limit, b.disk_limit), (2097152, 20971520))
  assert_eq((b.plan_timeout_sec, b.handler_timeout_sec), (5.0, 10.0))
  let gw = demo("caller")
  defer gw.close()
  assert_eq((gw.plan_timeout_sec, gw.handler_timeout_sec), (60.0, 45.0))
  assert_eq(
    integer(field(b.run("return [1,2,3]|filter(x>1)|count()"), "val")),
    2,
  )
  let too_many = b.run("return [{'k':1}]|join([{'k':1},{'k':1}],on='k')")
  assert_eq(text(too_many, "error"), "join() exceeded J_max=1 rows.")
  assert_eq(
    text(b.run("return [1,2,3,4]"), "error"),
    "return() rows (4) exceed N_max=3.",
  )
  assert_eq(
    text(b.run("return 'a\\nb\\nc\\nd'|count()"), "code"),
    "BUDGET_EXCEEDED",
  )
  let d = Broker::new(max_regex_scan_chars=3)
  defer d.close()
  assert_eq(
    text(d.run("return ['ab','ab']|filter(regex(x,'a'))"), "code"),
    "BUDGET_EXCEEDED",
  )
}

///|
async test "idempotency scope, duplicate tools and rollback" {
  let b = Broker::new()
  defer b.close()
  let mut calls = 0
  b.register(
    "demo.record",
    async fn(_) {
      @async.pause()
      calls += 1
      1
    },
    risk=1,
    integrity=0,
    compensate=async fn(_, _) { @async.pause() },
  )
  let code = try {
    b.register("demo.record", async fn(_) {
      @async.pause()
      2
    })
    ""
  } catch {
    Fault(c) => c
    e => raise e
  }
  assert_eq(code, "TOOL_COLLISION")
  let res = b.run(
    "v=demo.record(n=1);return get({},'absent')",
    rollback_on_error=true,
  )
  assert_eq(field(res, "rolled_back").stringify(), "[\"demo.record\"]")
  for scope in ["", "default", "other", "other"] {
    assert_true(
      field(b.run("return demo.record(n=1)", idempotency_scope=scope), "ok")
      is True,
    )
  }
  assert_true(field(b.run("n=1;return demo.record(n=n)"), "ok") is True)
  assert_eq(calls, 3)
}

///|
async test "q budgets reject preflight, failed callbacks refund, timeout remains charged" {
  let plan = "return q_extract('error',schema={'x':'bool'})"
  let b = Broker::new(max_q_entropy_per_session=1.0)
  defer b.close()
  assert_true(field(b.run(plan), "ok") is True)
  assert_eq(text(b.run(plan), "code"), "Q_ENTROPY_BUDGET_EXCEEDED")
  let d = Broker::new(handler_timeout_sec=0.01, extractor=async fn(_, _) {
    @async.sleep(100)
    { "x": true }
  })
  defer d.close()
  assert_eq(text(d.run(plan), "code"), "HANDLER_TIMEOUT")
  assert_eq(d.bits, 1.0)
  let f = Broker::new(extractor=async fn(_, _) {
    @async.pause()
    fail("EXTRACTION_FAILED")
  })
  defer f.close()
  assert_true(field(f.run(plan), "ok") is False)
  assert_eq(f.bits, 0.0)
  let g = Broker::new(plan_timeout_sec=0.01)
  defer g.close()
  g.register("slow.read", async fn(_) {
    @async.sleep(100)
    1
  })
  assert_eq(text(g.run("return slow.read()"), "code"), "EXECUTION_TIMEOUT")
}

///|
async test "standalone sqlite restart, wrong key refusal, bounded fingerprint" {
  let path = ".test-" + random_id()
  defer @fs.remove(path, allow_missing=true)
  let secret = @utf8.encode("12345678901234567890123456789012")
  let b = Broker::new(
    session_id="fixture",
    session_secret=secret,
    inline_cap_tokens=0,
  )
  b.attach_sqlite(path)
  let response = b.run("return {'z':1,'a':2}")
  let fp = field(response, "fp")
  assert_eq(text(fp, "type"), "object")
  assert_eq(text(fp, "reg"), "$0")
  let id = str(field(fp, "cap"))
  b.close()
  let d = Broker::new(session_id="fixture", session_secret=secret)
  defer d.close()
  d.attach_sqlite(path)
  assert_eq(d.read(id).data, ({ "z": 1, "a": 2 } : Json))
  let f = Broker::new(session_id="fixture")
  defer f.close()
  f.attach_sqlite(path)
  assert_true((Some(f.read(id)) catch { _ => None }) is None)
}
