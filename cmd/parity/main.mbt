// Local, deterministic fixtures. This program does not load external tools.

///|
fn field(v : Json, name : String) -> Json {
  if v is Object(m) {
    m.get(name).unwrap_or(@json.null)
  } else {
    @json.null
  }
}

///|
fn int(v : Json, name : String, default_ : Int32) -> Int32 {
  if field(v, name) is Number(n, ..) {
    n.to_int()
  } else {
    default_
  }
}

///|
async fn run(row : Json) -> Json {
  if field(row, "regex") is String(p) && field(row, "text") is String(s) {
    return Json::boolean(@actp.linear_regex_search(p, s))
  }
  if field(row, "steps") is Array(steps) {
    let pairs = steps.map(x => (int(x, "call", 0), int(x, "response", 0)))
    let t = @actp.simulate_append_only_conversation(
      int(row, "prefix", 0),
      pairs,
      int(row, "final", 0),
      field(row, "cache") is True,
    )
    return {
      "traces": @json.to_json(t),
      "metrics": @json.to_json(@actp.make_run_metrics("a", "w", "t", t)),
    }
  }
  let b = fixture(row)
  defer b.close()
  if field(row, "tools") is Array(tools) {
    for t in tools {
      guard field(t, "name") is String(name) else { fail("missing name") }
      let summary = if field(t, "summary") is String(s) { s } else { "" }
      let schema = if field(t, "schema") is Object(m) {
        Json::object(m)
      } else {
        Json::empty_object()
      }
      b.register(
        name,
        async fn(_) {
          @async.pause()
          field(t, "value")
        },
        egress="internal_ops",
        untrusted_metadata=field(t, "untrusted_metadata") is True,
        summary~,
        schema~,
        integrity=int(t, "integrity", 0),
        risk=int(t, "risk", 0),
      )
    }
  }
  if field(row, "find") is String(q) && field(row, "detail") is String(detail) {
    let ns = if field(row, "namespace") is String(s) { s } else { "" }
    return b.find(q, detail~, k=int(row, "k", 5), ns_filter=ns)
  }
  if field(row, "plans") is Array(plans) {
    let replies = []
    for p in plans {
      guard p is String(s) else { fail("invalid plan") }
      replies.push(b.run(s))
    }
    return Json::array(replies)
  }
  if field(row, "query") is String(q) {
    return @json.to_json(b.sgie_index().search(q, k=int(row, "k", 5)))
  }
  guard field(row, "plan") is String(plan) else { fail("missing plan") }
  b.run(plan, allow_raw_untrusted_return=field(row, "raw") is True)
}

///|
async fn main {
  if @env.args()[1] == "--stream" {
    return stream_fixtures()
  }
  guard @json.parse(
      @fs.read_text(@env.args()[1]),
      reject_duplicate_keys=true,
      preserve_number_repr=true,
    )
    is Array(rows) else {
    fail("expected array")
  }
  for row in rows {
    println(run(row).stringify())
  }
}

///|
fn fixture(row : Json) -> @actp.Broker {
  let extract : (async (Json, Json) -> Json)? = if field(row, "custom") is True {
    Some(async fn(data, schema) { callback("extractor", [data, schema]) })
  } else {
    None
  }
  @actp.Broker::new(
    extractor?=extract,
    session_id="test",
    session_secret=b"0123456789abcdef0123456789abcdef",
    inline_cap_tokens=int(row, "inline_cap_tokens", 8000),
    max_rows=int(row, "max_rows", 100000),
    max_join_rows=int(row, "max_join_rows", 50000),
    max_regex_scan_chars=int(row, "max_regex_scan_chars", 65536),
    max_q_entropy_per_call=int(row, "max_q_entropy_per_call", 24).to_double(),
    max_q_entropy_per_plan=int(row, "max_q_entropy_per_plan", 36).to_double(),
    max_q_entropy_per_session=int(row, "max_q_entropy_per_session", 128).to_double(),
    max_pipeline_rows=int(row, "max_pipeline_rows", 2147483647),
    max_sites=int(row, "max_tool_sites", 2147483647),
    max_registers=int(row, "max_registers", 256),
    strict_registers=field(row, "strict_registers") is True,
    ram_limit=int(row, "max_ram_bytes", 2097152),
    disk_limit=int(row, "max_disk_bytes", 20971520),
    strict_types=field(row, "strict_types") is True,
    fuse=field(row, "fuse_filter_count") is True,
  )
}
