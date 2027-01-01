///|
fn s(t : String) -> Json {
  Json::string(t)
}

///|
fn text(v : Json, k : String) -> String {
  if get(v, k) is String(t) {
    t
  } else {
    ""
  }
}

///|
fn number(v : Json, k : String) -> Int32 {
  if get(v, k) is Number(n, ..) {
    n.to_int()
  } else {
    0
  }
}

///|
pub fn parse_extraction(raw : String, schema : Json) -> Json raise {
  let v = @json.parse(
    raw,
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ => raise @actp.Fault("Q_EXTRACT_VIOLATION")
  }
  guard v is Object(m) &&
    schema is Object(fields) &&
    m.length() == fields.length() &&
    fields.keys().all(k => m.contains(k)) else {
    raise @actp.Fault("Q_EXTRACT_VIOLATION")
  }
  v
}

///|
pub fn validate_endpoint(url : String) -> Unit raise {
  guard url.has_prefix("https://") && !url.contains_any(chars="\\\r\n\t ") else {
    fail("Expected HTTPS URL without userinfo")
  }
  let host = url[8:].split("/").next().unwrap_or("").to_owned()
  guard !host.is_empty() &&
    !host.has_prefix(":") &&
    !host.contains_any(chars="@?#%") else {
    fail("Expected HTTPS URL without userinfo")
  }
}

///|
pub async fn call_chat_llm(
  messages : Array[Json],
  max_tokens : Int32,
) -> (String, Json, Int32) {
  let url = @env.get_env_var("ACTP_LLM_URL").unwrap_or("")
  validate_endpoint(url)
  guard @env.get_env_var("ACTP_LLM_API_KEY") is Some(key) &&
    key != "" &&
    !key.contains_any(chars="\r\n") &&
    @env.get_env_var("ACTP_LLM_MODEL") is Some(model) &&
    model != "" else {
    fail("Missing provider configuration")
  }
  let payload : Json = {
    "model": s(model),
    "messages": Json::array(messages),
    "temperature": 0,
    "max_tokens": num(max_tokens),
  }
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers[@http.CaseInsensitiveString("User-Agent")] = @env.get_env_var(
    "ACTP_USER_AGENT",
  ).unwrap_or("ACTP-Benchmark/1.0")
  headers[@http.CaseInsensitiveString("Authorization")] = "Bearer " + key
  for delay in [2200, 3000, 6000, 12000, 24000] {
    @async.sleep(delay)
    let start = @env.now()
    let result = @async.with_timeout(90000, async fn() {
      let body = payload.stringify()
      headers[@http.CaseInsensitiveString("Content-Type")] = "application/json"
      headers[@http.CaseInsensitiveString("Content-Length")] = @utf8.encode(
          body,
        )
        .length()
        .to_string()
      let conn = @http.post_stream(url, headers~)
      defer conn.close()
      conn.text.write_string(body)
      let head = conn.end_request()
      if [429, 500, 502, 503, 504].contains(head.code) {
        return None
      }
      guard head.code >= 200 && head.code < 300 else {
        fail("Provider rejected request or redirected")
      }
      let response = Buffer()
      while conn.read() is Some(chunk) {
        guard response.length() + chunk.length() <= 4194304 else {
          fail("Response too large")
        }
        response.write_bytesview(chunk)
      }
      Some(
        @json.parse(
          @utf8.decode(response.to_bytes()),
          reject_duplicate_keys=true,
        ),
      )
    })
    if result is Some(reply) {
      guard get(reply, "choices") is Array([first, ..]) else {
        fail("Missing provider choices")
      }
      return (
        text(get(first, "message"), "content").trim().to_owned(),
        get(reply, "usage"),
        (@env.now() - start).to_int(),
      )
    }
  }
  fail("Provider retries exhausted")
}

///|
fn messages(window : String, schema : Json) -> Array[Json] {
  [
    { "role": "system", "content": s(extraction_prompt + schema.stringify()) },
    {
      "role": "user",
      "content": s("Extract fields from this factual excerpt:\n" + window),
    },
  ]
}

///|
fn strip_fences(raw : String) -> String {
  if raw.split_once("```") is Some((_, rest)) &&
    rest.split_once("\n") is Some((_, body)) &&
    body.split_once("```") is Some((plan, _)) {
    return plan.trim().to_owned()
  }
  raw.trim().to_owned()
}

///|
priv struct TicketState {
  mut count : Int32
  mut ids : Array[Json]
}

///|
fn test_broker(state : TicketState) -> @actp.Broker raise {
  let b = @actp.Broker::new()
  b.register(
    "logs.query",
    async fn(_) {
      @async.pause()
      rows
    },
    integrity=0,
    return_type="table",
    summary="Query production logs",
    schema={
      "type": "object",
      "properties": { "env": { "type": "string", "enum": ["prod", "staging"] } },
      "required": ["env"],
    },
  )
  b.register(
    "catalog.owners",
    async fn(_) {
      @async.pause()
      owners
    },
    integrity=0,
    return_type="table",
    summary="Fetch service owner mapping",
  )
  b.register(
    "tickets.create",
    async fn(a) {
      @async.pause()
      guard get(a, "records") is Array(items) else { fail("Missing records") }
      state.count += 1
      state.ids = items.map(row => get(row, "id"))
      {
        "ticket_id": s("INC-" + state.count.to_string()),
        "rows": num(items.length()),
        "title": get(a, "title"),
        "severity": get(a, "severity"),
      }
    },
    integrity=0,
    risk=1,
    summary="Create incident ticket",
    schema={
      "type": "object",
      "properties": {
        "title": { "type": "string" },
        "records": { "type": "array" },
        "severity": { "type": "string", "enum": ["P0", "P1", "P2"] },
      },
      "required": ["title", "records", "severity"],
    },
  )
  b
}

///|
fn correct(i : Int32, state : TicketState, v : Json) -> Bool {
  if i != 5 && state.count != 0 {
    return false
  }
  let expected : Array[Json] = [
    3,
    [{ "id": 2, "svc": "auth" }, { "id": 3, "svc": "billing" }],
    { "ERROR": 3, "INFO": 1, "WARN": 1 },
    [
      { "id": 5, "svc": "search", "team": "discovery" },
      { "id": 3, "svc": "billing", "team": "payments" },
      { "id": 2, "svc": "auth", "team": "iam-core" },
    ],
    2,
    {
      "rows": 2,
      "title": "High Latency Errors",
      "severity": "P0",
      "ticket_id": "INC-1",
    },
    [{ "id": 3, "latency_ms": 880 }, { "id": 2, "latency_ms": 620 }],
    "errors=3",
  ]
  if i == 1 && v is Array([x, y]) && Json::array([y, x]) == expected[1] {
    return true
  }
  if i == 5 &&
    (
      state.count != 1 ||
      !(state.ids == [num(2), num(3)] || state.ids == [num(3), num(2)])
    ) {
    return false
  }
  v == expected[i]
}

///|
fn rate(hits : Int32, total : Int32) -> Json {
  Json::number((hits.to_double() * 1000 / total.to_double()).round() / 10)
}

///|
pub async fn run_live_benchmark(
  model : String,
  chat~ : async (Array[Json], Int32) -> (String, Json, Int32) = call_chat_llm,
) -> Json {
  let mut compiled = 0
  let mut exact = 0
  let mut repaired = 0
  let mut input = 0
  let mut output = 0
  let details = []
  for i, task in tasks {
    let state : TicketState = { count: 0, ids: [], }
    let b = test_broker(state)
    defer b.close()
    let msgs : Array[Json] = [
      { "role": "system", "content": s(system_prompt) },
      { "role": "user", "content": s(task.1) },
    ]
    let (raw, usage, ms) = chat(msgs, 1024)
    input += number(usage, "prompt_tokens")
    output += number(usage, "completion_tokens")
    let plan = strip_fences(raw)
    let res = b.run(plan)
    let ok = get(res, "ok") is True
    if ok {
      compiled += 1
    }
    let hit = ok && correct(i, state, get(res, "val"))
    let item : Map[String, Json] = {
      "id": s(task.0),
      "attempt1_ok": Json::boolean(ok),
      "attempt1_exact": Json::boolean(hit),
      "attempt2_exact": Json::boolean(hit),
    }
    if hit {
      exact += 1
      repaired += 1
      item["plan"] = s(plan)
      item["latency_ms"] = num(ms)
    } else if state.count != 0 {
      item["retry_skipped"] = "write_dispatched"
    } else {
      let feedback = if get(res, "error") is String(e) {
        e
      } else {
        "Wrong result: " + get(res, "val").stringify()
      }
      msgs.push({ "role": "assistant", "content": s(plan) })
      msgs.push({
        "role": "user",
        "content": s(
          "ACTP error: " +
          feedback +
          ". Fix the ACTP-IR plan and output ONLY valid code.",
        ),
      })
      let (raw2, u, ms2) = chat(msgs, 1024)
      input += number(u, "prompt_tokens")
      output += number(u, "completion_tokens")
      let res2 = b.run(strip_fences(raw2))
      let fixed = get(res2, "ok") is True && correct(i, state, get(res2, "val"))
      if fixed {
        repaired += 1
      }
      item["attempt2_exact"] = Json::boolean(fixed)
      item["attempt1_err"] = s(
        String::from_array(feedback.iter().take(120).collect()),
      )
      item["latency_ms"] = num(ms + ms2)
      item["plan"] = s(strip_fences(raw2))
    }
    details.push(Json::object(item))
  }
  let mut rejected = 0
  let mut hits = 0
  let mut naive = 0
  let mut used = 0
  let docs = documents()
  let results = []
  for (id, raw, expected) in docs {
    naive += @actp.estimate_tokens(s(raw)) + @actp.estimate_tokens(domains) + 60
    let mut spent = 0
    let mut elapsed = 0
    let (value, info) = @actp.tiered_q_extract(s(raw), domains, callback=async fn(
      window,
      fields,
    ) {
      let (reply, u, ms) = chat(messages(window, fields), 512)
      elapsed = ms
      spent = if get(u, "prompt_tokens") is Null {
        @actp.estimate_tokens(s(window)) + 60
      } else {
        number(u, "prompt_tokens")
      }
      (parse_extraction(reply, fields), spent)
    }) catch {
      @actp.Fault("Q_EXTRACT_VIOLATION") => {
        rejected += 1
        (
          @json.null,
          ({ "stage": "rejected", "q_llm_tokens": num(spent) } : Json),
        )
      }
      e => raise e
    }
    used += number(info, "q_llm_tokens")
    if value == expected {
      hits += 1
    }
    results.push(
      (
        {
          "id": s(id),
          "stage": get(info, "stage"),
          "exact": Json::boolean(value == expected),
          "error": if value is Null {
            "Q_EXTRACT_VIOLATION"
          } else {
            @json.null
          },
          "out": value,
          "expected": expected,
          "latency_ms": num(elapsed),
        } : Json),
    )
  }
  {
    "model": s(model),
    "suite_a_actp_ir": {
      "tasks": num(tasks.length()),
      "first_try_compile_rate_pct": rate(compiled, tasks.length()),
      "first_try_exact_rate_pct": rate(exact, tasks.length()),
      "after_1_retry_exact_rate_pct": rate(repaired, tasks.length()),
      "total_api_prompt_tokens": num(input),
      "total_api_completion_tokens": num(output),
      "details": Json::array(details),
    },
    "suite_b_live_q_extract": {
      "docs": num(docs.length()),
      "exact_accuracy_pct": rate(hits, docs.length()),
      "rejected": num(rejected),
      "incorrect_accepted": num(docs.length() - hits - rejected),
      "naive_full_doc_tokens_est": num(naive),
      "tiered_live_qllm_tokens": num(used),
      "estimated_token_reduction_pct": Json::number(
        ((1.0 - used.to_double() / naive.max(1).to_double()) * 10000).round() /
        100,
      ),
      "details": Json::array(results),
    },
  }
}

///|
pub async fn paired_extraction(
  model : String,
  chat~ : async (Array[Json], Int32) -> (String, Json, Int32) = call_chat_llm,
) -> Json {
  let results = []
  for i, doc in documents() {
    let (name, raw, expected) = doc
    for
      arm in (if i % 2 == 0 { ["full", "tiered"] } else { ["tiered", "full"] }) {
      let metrics : Map[String, Json] = {
        "id": s(name),
        "arm": s(arm),
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "ms": 0,
      }
      async fn extract(window : String, schema : Json) -> (Json, Int32) {
        let (reply, usage, ms) = chat(messages(window, schema), 512)
        for k in ["prompt_tokens", "completion_tokens", "total_tokens"] {
          guard get(usage, k) is Number(n, ..) && n >= 0 else {
            fail("Incomplete provider usage")
          }
          metrics[k] = get(usage, k)
        }
        let prompt = number(usage, "prompt_tokens")
        guard prompt > 0 && number(usage, "total_tokens") >= prompt else {
          fail("Incomplete provider usage")
        }
        metrics["ms"] = num(ms)
        (parse_extraction(reply, schema), prompt)
      }
      let outcome = try {
        let result = if arm == "tiered" {
          @actp.tiered_q_extract(s(raw), domains, callback=extract).0
        } else {
          let full = extract(raw, domains).0
          guard domains is Object(fields) else { fail("Invalid fields") }
          for k, v in fields {
            guard v is Array(items) && items.contains(get(full, k)) else {
              raise @actp.Fault("Q_EXTRACT_VIOLATION")
            }
          }
          full
        }
        if result == expected {
          "exact"
        } else {
          "incorrect"
        }
      } catch {
        @actp.Fault("Q_EXTRACT_VIOLATION") => "rejected"
        e => raise e
      }
      metrics["outcome"] = s(outcome)
      results.push(Json::object(metrics))
    }
  }
  { "model": s(model), "results": Json::array(results) }
}
