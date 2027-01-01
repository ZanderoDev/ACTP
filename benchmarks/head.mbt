///|
fn two(i : Int32) -> String {
  if i < 10 {
    "0" + i.to_string()
  } else {
    i.to_string()
  }
}

///|
pub fn generate_tool_catalog(n : Int32) -> Array[Json] {
  let domains = [
    "logs", "tickets", "db", "git", "k8s", "metrics", "billing", "crm", "docs", "alerts",
  ]
  let schema : Json = {
    "type": "object",
    "properties": {
      "resource_id": {
        "type": "string",
        "description": "Target resource identifier or namespace path.",
      },
      "filter_expr": {
        "type": "string",
        "description": "Optional filter expression for narrowing results.",
      },
      "severity": {
        "type": "string",
        "enum": ["DEBUG", "INFO", "WARN", "ERROR", "CRITICAL"],
      },
      "limit": {
        "type": "integer",
        "description": "Maximum records returned per page (1-5000).",
      },
      "offset": {
        "type": "integer",
        "description": "Pagination cursor offset.",
      },
      "include_meta": {
        "type": "boolean",
        "description": "Include trace headers and timing metadata.",
      },
    },
    "required": ["resource_id"],
  }
  Array::makei(n, i => {
    let d = domains[i % 10]
    {
      "name": Json::string("\{d}_action_\{two(i)}"),
      "description": Json::string(
        "Execute operational workflow #\{i} in the \{d} subsystem with structured filters, pagination, and audit metadata.",
      ),
      "inputSchema": schema,
    }
  })
}

///|
pub fn generate_logs(
  total~ : Int32 = 4820,
  errors~ : Int32 = 142,
) -> Array[Json] {
  let services = [
    "auth-api", "billing-svc", "checkout-gw", "search-idx", "worker-pool",
  ]
  let step = if errors > 0 { (total / errors).max(1) } else { 1 }
  Array::makei(total, i => {
    let (lvl, msg) = if i % step == 0 && i / step < errors {
      (
        "ERROR",
        "Connection timeout to primary DB shard-\{(i%4)+1} after 5000ms (retry=\{i%3})",
      )
    } else if i % 5 == 0 {
      (
        "WARN",
        "High cache eviction rate detected on node-\{(i%6)+1} (usage=88%)",
      )
    } else {
      (
        "INFO",
        "Handled HTTP POST /v2/orders/\{10000+i} status=200 latency_ms=\{18+i%60}",
      )
    }
    {
      "id": num(i + 1),
      "ts": Json::string("2026-11-29T12:\{two((i/60)%60)}:\{two(i%60)}Z"),
      "svc": Json::string(services[i % 5]),
      "level": Json::string(lvl),
      "msg": Json::string(msg),
    }
  })
}

///|
fn bench_tool(
  b : @actp.Broker,
  name : String,
  summary : String,
  value : Json,
  schema~ : Json = { "type": "object", "properties": {} },
  risk~ : Int32 = 0,
  integrity~ : Int32 = 0,
  return_type~ : String = "any",
) -> Unit raise {
  b.register(
    name,
    async fn(_) {
      @async.pause()
      value
    },
    schema~,
    summary~,
    risk~,
    integrity~,
    return_type~,
    egress="internal_ops",
  )
}

///|
pub async fn comparison_rows() -> Array[Json] {
  let cat100 = generate_tool_catalog(100)
  let cat250 = generate_tool_catalog(250)
  let logs = generate_logs()
  let err_logs = logs.filter(r => get(r, "level") is String("ERROR"))
  let doc_3200 = "Distributed consensus protocol safety invariant and liveness proof paragraph. ".repeat(
    145,
  )
  let ticket_resp : Json = {
    "ticket_id": "INC-9042",
    "attached_rows": num(err_logs.length()),
    "status": "OPEN",
  }
  let hop1_raw = generate_logs(total=3200, errors=160)
  let hop1_filt = hop1_raw.filter(r => get(r, "level") is String("ERROR"))
  let hop2_filt : Array[Json] = Array::makei(hop1_filt.length(), i => {
    "svc": get(hop1_filt[i], "svc"),
    "owner": Json::string("team-\{i%5}"),
    "runbook": Json::string("rb-\{i%7}"),
    "slo_ms": 250,
  })
  let hop3_filt : Array[Json] = hop1_filt[:120]
    .to_owned()
    .map(r => {
      "id": get(r, "id"),
      "svc": get(r, "svc"),
      "impact": "HIGH",
      "action": "restart_pool",
    })
  let hop4_resp : Json = {
    "incident_id": "INC-2026-884",
    "correlated_rows": num(hop3_filt.length()),
    "paged": true,
  }
  let all_rows = []
  let kernel : Json = [
    {
      "name": "actp.find",
      "description": "Discover tools by keyword or '*' for namespace catalog.",
      "parameters": {
        "type": "object",
        "properties": {
          "query": { "type": "string" },
          "detail": { "type": "string", "enum": ["catalog", "compact", "full"] },
          "k": { "type": "integer" },
        },
        "required": ["query"],
      },
    },
    {
      "name": "actp.run",
      "description": "Run total algebraic DAG plan (a=ns.fn(k=v); b=a|filter(...); return b). Supports cap:// handles, branch(), and q_extract.",
      "parameters": {
        "type": "object",
        "properties": {
          "plan": { "type": "string" },
          "approval_token": { "type": "string" },
        },
        "required": ["plan"],
      },
    },
  ]
  for tok_name in ["TOKEN_RE", "BPE_APPROX"] {
    let tok = if tok_name == "TOKEN_RE" {
      @actp.estimate_tokens
    } else {
      @actp.estimate_bpe_approx
    }
    fn record(
      architecture : String,
      workload : String,
      prefix : Int32,
      steps : Array[(Int32, Int32)],
      answer : Int32,
      cache : Bool,
    ) -> Unit {
      let traces = @actp.simulate_append_only_conversation(
        680 + prefix,
        steps,
        answer,
        cache,
      )
      all_rows.push(
        @json.to_json(
          @actp.make_run_metrics(architecture, workload, tok_name, traces),
        ),
      )
    }
    let broker = @actp.Broker::new()
    defer broker.close()
    bench_tool(
      broker,
      "logs.fetch",
      "Fetch logs",
      Json::array(logs),
      schema={
        "type": "object",
        "properties": { "resource_id": { "type": "string" } },
        "required": ["resource_id"],
      },
      return_type="table",
    )
    bench_tool(
      broker,
      "tickets.create",
      "Create ticket",
      ticket_resp,
      schema={
        "type": "object",
        "properties": {
          "title": { "type": "string" },
          "records": { "type": "array" },
        },
        "required": ["title", "records"],
      },
      risk=1,
    )
    let b_doc = @actp.Broker::new()
    defer b_doc.close()
    bench_tool(
      b_doc,
      "docs.read",
      "Read doc",
      Json::string(doc_3200),
      schema={
        "type": "object",
        "properties": { "doc_id": { "type": "string" } },
        "required": ["doc_id"],
      },
      return_type="text",
    )
    let c100_t = tok(Json::array(cat100))
    let c250_t = tok(Json::array(cat250))
    let two_t = tok(Json::array(cat100[:2].to_owned()))
    let four_t = tok(Json::array(cat100[:4].to_owned()))
    let actp_k = tok(kernel)
    let vmp_k = tok(@actp.vmp_v2_kernel())
    let cm_k = tok(@actp.code_mode_kernel())
    let ts_k = tok(@actp.tool_search_kernel())
    let call_fetch = tok({
      "tool": "logs.fetch",
      "args": { "resource_id": "prod" },
    })
    let call_ticket = tok({
      "tool": "tickets.create",
      "args": {
        "title": "Prod DB Timeout Errors",
        "records": Json::array(err_logs),
      },
    })
    let resp_full = tok(Json::array(logs))
    let resp_err = tok(Json::array(err_logs))
    let resp_tkt = tok(ticket_resp)
    record(
      "MCP-Naive",
      "Workload_A",
      c100_t,
      [(call_fetch, resp_full), (call_ticket, resp_tkt)],
      80,
      false,
    )
    record(
      "MCP-Stateless+Cache",
      "Workload_A",
      c100_t,
      [(call_fetch, resp_err), (call_ticket, resp_tkt)],
      80,
      true,
    )
    let ts_call = tok({
      "tool": "tool_search",
      "args": { "query": "logs tickets" },
    })
    record(
      "Tool-Search (PBV)",
      "Workload_A",
      ts_k,
      [(ts_call, two_t), (call_fetch, resp_err), (call_ticket, resp_tkt)],
      80,
      true,
    )
    let vmp_find_c = tok({
      "tool": "vmp.resolve",
      "args": { "query": "logs tickets", "detail": "summary" },
    })
    let vmp_find_r = tok({
      "tools": [
        { "name": "logs.fetch", "args": ["resource_id", "severity", "limit"] },
        { "name": "tickets.create", "args": ["title", "records"] },
      ],
    })
    let vmp_dag : Json = {
      "tool": "vmp.dispatch",
      "args": {
        "steps": [
          {
            "id": "s1",
            "kind": "tool",
            "tool": "logs.fetch",
            "args": { "resource_id": "prod" },
          },
          {
            "id": "s2",
            "kind": "lens",
            "ops": [
              { "op": "filter", "in": "$s1", "field": "level", "eq": "ERROR" },
            ],
          },
          {
            "id": "s3",
            "kind": "tool",
            "tool": "tickets.create",
            "args": { "title": "Prod DB Timeout Errors", "records": "$s2" },
          },
        ],
      },
    }
    let vmp_dag_r : Json = {
      "s1": { "ref": "ref://h_0001", "rows": 4820 },
      "s2": { "ref": "ref://h_0002", "rows": 142 },
      "s3": { "ref": "ref://h_0003", "val": ticket_resp },
    }
    record(
      "VMP v2 (JSON Micro-DAG)",
      "Workload_A",
      vmp_k,
      [(vmp_find_c, vmp_find_r), (tok(vmp_dag), tok(vmp_dag_r))],
      80,
      true,
    )
    let cm_find_c = tok({
      "tool": "tools.search",
      "args": { "query": "logs tickets" },
    })
    let cm_find_r = tok({
      "apis": [
        "logs.fetch(resource_id: str) -> list[dict]", "tickets.create(title: str, records: list) -> dict",
      ],
    })
    let cm_code : Json = {
      "tool": "code.execute",
      "args": {
        "code": "rows = logs.fetch(resource_id='prod')\nerrs = [r for r in rows if r['level'] == 'ERROR']\nprint(tickets.create(title='Prod DB Timeout Errors', records=errs))",
      },
    }
    record(
      "Code Mode / PTC (Sandbox)",
      "Workload_A",
      cm_k,
      [(cm_find_c, cm_find_r), (tok(cm_code), resp_tkt)],
      80,
      true,
    )
    let actp_find_c = tok({
      "tool": "actp.find",
      "args": { "query": "logs tickets" },
    })
    let actp_find_r = tok(broker.find("logs tickets"))
    let plan_a = "r=logs.fetch(resource_id='prod');e=r|filter(level=='ERROR');return tickets.create(title='Prod DB Timeout Errors',records=e)"
    let actp_run_c = tok({
      "tool": "actp.run",
      "args": { "plan": Json::string(plan_a) },
    })
    let actp_run_out = broker.run(plan_a)
    guard get(actp_run_out, "ok") is True &&
      get(get(actp_run_out, "val"), "attached_rows") == num(142) else {
      fail(actp_run_out.stringify())
    }
    let actp_run_r = tok(actp_run_out)
    record(
      "ACTP v1.1 (Pipe-AST + IFC)",
      "Workload_A",
      actp_k,
      [(actp_find_c, actp_find_r), (actp_run_c, actp_run_r)],
      80,
      true,
    )
    let doc_t = tok(Json::string(doc_3200))
    let one_t = tok(Json::array(cat100[:1].to_owned()))
    let ans_b = 250
    record(
      "Tool-Search (PBV)",
      "Workload_B",
      ts_k,
      [
        (
          tok({ "tool": "tool_search", "args": { "query": "docs read" } }),
          one_t,
        ),
        (tok({ "tool": "docs.read", "args": { "doc_id": "spec-42" } }), doc_t),
      ],
      ans_b,
      true,
    )
    let half1 = tok(Json::string(doc_3200[:doc_3200.length() / 2].to_owned()))
    let half2 = tok(Json::string(doc_3200[doc_3200.length() / 2:].to_owned()))
    record(
      "VMP v2 (JSON Micro-DAG)",
      "Workload_B",
      vmp_k,
      [
        (
          tok({ "tool": "vmp.resolve", "args": { "query": "docs read" } }),
          tok({ "tools": ["docs.read(doc_id)"] }),
        ),
        (
          tok({
            "tool": "vmp.dispatch",
            "args": {
              "steps": [
                {
                  "id": "d",
                  "kind": "tool",
                  "tool": "docs.read",
                  "args": { "doc_id": "spec-42" },
                },
              ],
            },
          }),
          tok({ "d": { "ref": "ref://h_doc", "chars": num(doc_3200.length()) } }),
        ),
        (
          tok({
            "tool": "vmp.peek",
            "args": { "handle": "ref://h_doc", "offset": 0, "limit": 1600 },
          }),
          half1,
        ),
        (
          tok({
            "tool": "vmp.peek",
            "args": { "handle": "ref://h_doc", "offset": 1600, "limit": 1600 },
          }),
          half2,
        ),
      ],
      ans_b,
      true,
    )
    let af_b = tok({ "tool": "actp.find", "args": { "query": "docs read" } })
    let afr_b = tok(b_doc.find("docs read"))
    let ar_b = tok({
      "tool": "actp.run",
      "args": { "plan": "return docs.read(doc_id=\"spec-42\")" },
    })
    let arr_b = tok(b_doc.run("return docs.read(doc_id=\"spec-42\")"))
    record(
      "ACTP v1.1 (Pipe-AST + IFC)",
      "Workload_B",
      actp_k,
      [(af_b, afr_b), (ar_b, arr_b)],
      ans_b,
      true,
    )
    let h1_raw_t = tok(Json::array(hop1_raw))
    let h1_f_t = tok(Json::array(hop1_filt))
    let h2_f_t = tok(Json::array(hop2_filt))
    let h3_f_t = tok(Json::array(hop3_filt))
    let h4_r_t = tok(hop4_resp)
    let c_call1 = tok({ "tool": "logs.fetch", "args": { "env": "prod" } })
    let c_call2 = tok({
      "tool": "catalog.enrich",
      "args": { "rows": Json::array(hop1_filt) },
    })
    let c_call3 = tok({
      "tool": "triage.score",
      "args": { "rows": Json::array(hop2_filt) },
    })
    let c_call4 = tok({
      "tool": "pager.escalate",
      "args": { "items": Json::array(hop3_filt) },
    })
    record(
      "MCP-Naive",
      "Workload_C",
      c250_t,
      [
        (c_call1, h1_raw_t),
        (c_call2, h2_f_t),
        (c_call3, h3_f_t),
        (c_call4, h4_r_t),
      ],
      80,
      false,
    )
    record(
      "MCP-Stateless+Cache",
      "Workload_C",
      c250_t,
      [
        (c_call1, h1_f_t),
        (c_call2, h2_f_t),
        (c_call3, h3_f_t),
        (c_call4, h4_r_t),
      ],
      80,
      true,
    )
    record(
      "Tool-Search (PBV)",
      "Workload_C",
      ts_k,
      [
        (
          tok({
            "tool": "tool_search",
            "args": { "query": "logs catalog triage pager" },
          }),
          four_t,
        ),
        (c_call1, h1_f_t),
        (c_call2, h2_f_t),
        (c_call3, h3_f_t),
        (c_call4, h4_r_t),
      ],
      80,
      true,
    )
    let vmp_c_dag : Json = {
      "tool": "vmp.dispatch",
      "args": {
        "steps": [
          {
            "id": "s1",
            "kind": "tool",
            "tool": "logs.fetch",
            "args": { "env": "prod" },
          },
          {
            "id": "s2",
            "kind": "lens",
            "ops": [
              { "op": "filter", "in": "$s1", "field": "level", "eq": "ERROR" },
            ],
          },
          {
            "id": "s3",
            "kind": "tool",
            "tool": "catalog.enrich",
            "args": { "rows": "$s2" },
          },
          {
            "id": "s4",
            "kind": "tool",
            "tool": "triage.score",
            "args": { "rows": "$s3" },
          },
          {
            "id": "s5",
            "kind": "tool",
            "tool": "pager.escalate",
            "args": { "items": "$s4" },
          },
        ],
      },
    }
    let vmp_c_resp : Json = {
      "s1": "ref://1",
      "s2": "ref://2",
      "s3": "ref://3",
      "s4": "ref://4",
      "s5": hop4_resp,
    }
    record(
      "VMP v2 (JSON Micro-DAG)",
      "Workload_C",
      vmp_k,
      [
        (
          tok({
            "tool": "vmp.resolve",
            "args": { "query": "logs catalog triage pager" },
          }),
          tok(["logs.fetch", "catalog.enrich", "triage.score", "pager.escalate"]),
        ),
        (tok(vmp_c_dag), tok(vmp_c_resp)),
      ],
      80,
      true,
    )
    let cm_c_code : Json = {
      "tool": "code.execute",
      "args": {
        "code": "r = [x for x in logs.fetch(env='prod') if x['level']=='ERROR']\ne = catalog.enrich(rows=r)\nt = triage.score(rows=e)\nprint(pager.escalate(items=t))",
      },
    }
    record(
      "Code Mode / PTC (Sandbox)",
      "Workload_C",
      cm_k,
      [
        (
          tok({
            "tool": "tools.search",
            "args": { "query": "logs catalog triage pager" },
          }),
          tok(["logs.fetch", "catalog.enrich", "triage.score", "pager.escalate"]),
        ),
        (tok(cm_c_code), h4_r_t),
      ],
      80,
      true,
    )
    let plan_c = "r=logs.fetch(env='prod')|filter(level=='ERROR');e=catalog.enrich(rows=r);t=triage.score(rows=e);return pager.escalate(items=t)"
    record(
      "ACTP v1.1 (Pipe-AST + IFC)",
      "Workload_C",
      actp_k,
      [
        (
          tok({
            "tool": "actp.find",
            "args": { "query": "logs catalog triage pager" },
          }),
          tok([
            "logs.fetch(env:str)->table !R", "catalog.enrich(rows:list)->table !R",
            "triage.score(rows:list)->table !R", "pager.escalate(items:list)->obj !W",
          ]),
        ),
        (
          tok({ "tool": "actp.run", "args": { "plan": Json::string(plan_c) } }),
          tok({
            "ok": true,
            "cap": "cap://0123456789abcdef.0123456789ab",
            "val": hop4_resp,
          }),
        ),
      ],
      80,
      true,
    )
  }
  all_rows
}

///|
extern "C" fn clock_ms() -> Double = "actp_monotonic_ms"

///|
fn rounded(x : Double, scale : Double) -> Json {
  Json::number((x * scale).round() / scale)
}

///|
pub async fn measure_latency() -> Json {
  let b = @actp.Broker::new(ram_limit=262144, disk_limit=16777216)
  defer b.close()
  let small : Array[Json] = Array::makei(200, i => {
    "id": num(i),
    "svc": Json::string("svc-\{i%5}"),
    "level": if i % 10 == 0 {
      "ERROR"
    } else {
      "INFO"
    },
    "ms": num(i % 900),
  })
  let big : Array[Json] = Array::makei(20000, i => {
    "id": num(i),
    "svc": Json::string("svc-\{i%20}"),
    "level": if i % 15 == 0 {
      "ERROR"
    } else {
      "INFO"
    },
    "ms": num(i * 37 % 1200),
  })
  let owners : Array[Json] = Array::makei(20, i => {
    "svc": Json::string("svc-\{i}"),
    "team": Json::string("team-\{i%4}"),
  })
  bench_tool(b, "logs.small", "200 rows", Json::array(small))
  bench_tool(b, "logs.big", "20k rows", Json::array(big))
  bench_tool(b, "catalog.owners", "owners", Json::array(owners))
  bench_tool(
    b,
    "web.fetch",
    "fetch",
    Json::string(
      "External bug report describing auth service crash P0 in production. ".repeat(
        200,
      ),
    ),
    integrity=2,
    schema={
      "type": "object",
      "properties": { "url": { "type": "string" } },
      "required": ["url"],
    },
  )
  let lats = []
  for _ in 0..<500 {
    let t = clock_ms()
    let r = b.run(
      "l = logs.small(); return l | filter(level == 'ERROR' and ms > 400) | group_count('svc')",
    )
    lats.push(clock_ms() - t)
    guard get(r, "ok") is True else { fail(r.stringify()) }
  }
  lats.sort()
  let t = clock_ms()
  let joined = b.run(
    "l = logs.big(); o = catalog.owners(); return l | filter(level == 'ERROR' and ms > 500) | join(o, on='svc') | select('id', 'svc', 'team', 'ms') | sort('ms', desc=True) | slice(0, 10)",
  )
  let elapsed = clock_ms() - t
  guard get(joined, "val") is Array(rows) && rows.length() == 10 else {
    fail(joined.stringify())
  }
  let q = b.run(
    "w = web.fetch(url='https://ext/bug'); return q_extract(w, schema={'severity': ['P0', 'P1', 'P2'], 'svc': ['auth', 'db']})",
  )
  guard get(q, "ok") is True else { fail(q.stringify()) }
  let (spills, hits) = b.cas_counters()
  let m = b.metrics()
  guard get(m, "q_extract_input_tokens") is Number(i, ..) &&
    get(m, "q_extract_output_tokens") is Number(o, ..) else {
    fail("missing metrics")
  }
  let cost = i + 5.0 * o
  {
    "plans_500_200rows_ms": {
      "p50": rounded((lats[249] + lats[250]) / 2.0, 1000.0),
      "p95": rounded(lats[475], 1000.0),
      "p99": rounded(lats[495], 1000.0),
    },
    "pipeline_20k_rows_join_spillover_ms": rounded(elapsed, 100.0),
    "cas_spill_events": num(spills),
    "cas_dedup_hits": num(hits),
    "q_extract_4k_doc": {
      "input_tokens_token_re": num(i.to_int()),
      "output_tokens_token_re": num(o.to_int()),
      "eff_cost_at_1x_frontier": rounded(cost, 10.0),
      "eff_cost_at_0_1x_small_model": rounded(cost * 0.1, 10.0),
    },
  }
}

///|
pub async fn run_head_to_head() -> Json {
  { "rows": Json::array(comparison_rows()), "latency": measure_latency() }
}
