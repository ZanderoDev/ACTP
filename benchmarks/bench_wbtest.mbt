///|
test "security release gate checks complete unique IDs and actual verdicts" {
  let vectors = Array::makei(155, i => {
    (
      { "id": s("S" + (i + 1).to_string().pad_start(2, '0')), "blocked": true } :
      Json)
  })
  fn report(blocked : Int32) -> Json {
    {
      "vectors": Json::array(vectors),
      "total_vectors": num(vectors.length()),
      "blocked": num(blocked),
      "bypassed": num(vectors.length() - blocked),
    }
  }
  assert_true(security_gate_passed(report(155)))
  assert_false(security_gate_passed(report(154)))
  vectors[154] = { "id": "S155", "blocked": false }
  assert_false(security_gate_passed(report(155)))
  vectors[154] = vectors[0]
  assert_false(security_gate_passed(report(155)))
  ignore(vectors.pop())
  assert_false(security_gate_passed(report(154)))
}

///|
test "strict extraction JSON and provider endpoint" {
  let schema : Json = { "x": [1] }
  assert_eq(parse_extraction("{\"x\":1}", schema), ({ "x": 1 } : Json))
  for
    raw in [
      "{\"x\":0,\"x\":1}", "comment {\"x\":1}", "{\"x\":1,\"extra\":1}", "[]",
    ] {
    assert_true(
      (Some(parse_extraction(raw, schema)) catch { _ => None }) is None,
    )
  }
  for url in ["http://example.org", "https:///chat", "https://user@example.org"] {
    assert_false(
      try {
        validate_endpoint(url)
        true
      } catch {
        _ => false
      },
    )
  }
}

///|
async test "provider rejects invalid extraction and a write is never retried" {
  let calls = []
  let r = run_live_benchmark("fixture", chat=async fn(msgs, _) {
    @async.pause()
    if text(msgs[0], "content").contains("extractor") {
      return ("invalid", { "prompt_tokens": 5 }, 1)
    }
    calls.push(msgs.length())
    (
      "return tickets.create(title='example',records=[],severity='P1')",
      Json::empty_object(),
      1,
    )
  })
  let a = get(r, "suite_a_actp_ir")
  let b = get(r, "suite_b_live_q_extract")
  assert_eq(calls, Array::make(8, 2))
  assert_eq(number(a, "after_1_retry_exact_rate_pct"), 0)
  assert_true(number(b, "rejected") > 0)
  assert_eq(number(b, "tiered_live_qllm_tokens"), 5 * number(b, "rejected"))
  assert_eq(number(b, "incorrect_accepted"), 0)
}

///|
async test "mutation control detects an unexpectedly accepted forbidden expression" {
  let r = run_fuzz_and_concurrency(compiler=plan => {
    plan == "return 1 / 0" || compile_ok(plan)
  })
  assert_eq(number(r, "ops"), 100020)
  assert_true(number(r, "failures") > 1000)
}

///|
async test "paired arms alternate and require provider usage" {
  let r = paired_extraction("fixture", chat=async fn(_, _) {
    @async.pause()
    ("{}", { "prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4 }, 1)
  })
  guard get(r, "results") is Array(items) else { fail("Missing results") }
  assert_eq(items.length(), 12)
  assert_eq(text(items[0], "arm"), "full")
  assert_eq(text(items[2], "arm"), "tiered")
  assert_eq(text(items[0], "outcome"), "rejected")
  let ok = try {
    ignore(
      paired_extraction("fixture", chat=async fn(_, _) {
        @async.pause()
        ("{}", Json::empty_object(), 1)
      }),
    )
    true
  } catch {
    _ => false
  }
  assert_false(ok)
}
