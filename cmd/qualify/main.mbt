///|
fn get(v : Json, k : String) -> Json raise {
  guard v is Object(m) && m.get(k) is Some(x) else { fail("missing " + k) }
  x
}

///|
fn string(v : Json) -> String raise {
  guard v is String(s) else { fail("not a string") }
  s
}

///|
async fn main {
  guard @env.args().get(1) is Some(bin) else {
    fail("Pass the path of the native actp executable")
  }
  guard @env.rand(16) is Some(bytes) else { fail("random unavailable") }
  let home = ".qualification-" + @hex.encode(bytes)
  defer @fs.remove(home, recursive=true, allow_missing=true)
  async fn cli(args : Array[String]) -> Json {
    let cmd = ["--home", home]
    cmd.append(args)
    @json.parse(
      @process.run(bin, cmd, stdout=Collect, accepted_exit_code=fn(c) {
        c == 0 || c == 1
      }).stdout_text(),
    )
  }
  let token = cli(["tokens", "create", "--principal", "qa", "--harness", "soak"])
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers[@http.CaseInsensitiveString("Authorization")] = "Bearer " +
    string(get(token, "bearer_token"))
  let start = @env.now()
  @async.with_timeout(30000, async fn() {
    @async.with_task_group(async fn(group) {
      let (rx, out) = @process.read_from_process()
      defer rx.close()
      let child = @process.spawn(
        group,
        bin,
        ["--home", home, "serve", "--port", "0"],
        stderr=Shared(out),
        accepted_exit_code=fn(_) { true },
      )
      defer child.cancel()
      guard rx.text.read_line() is Some(line) else { fail("missing endpoint") }
      let url = line.trim().to_owned().replace(old="Listening on ", new="") +
        "/mcp"
      let request : Json = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
          "name": "actp.run",
          "arguments": { "plan": "return [1,2,3] | count()" },
        },
      }
      let (denied, _) = @http.post_json(url, request)
      assert_eq(denied.code, 401)
      for _ in 0..<100 {
        let (resp, body) = @http.post_json(url, request, headers~)
        assert_eq(resp.code, 200)
        let result = get(get(body.json(), "result"), "structuredContent")
        assert_eq(get(result, "val").stringify(), "3")
      }
      ignore(cli(["tokens", "revoke", string(get(token, "token_id"))]))
      let (revoked, _) = @http.post_json(url, request, headers~)
      assert_eq(revoked.code, 401)
    })
  })
  let bound = cli([
    "bind",
    "--name",
    "local",
    "--",
    bin,
    "--home",
    home + "/empty",
    "serve",
    "--stdio",
  ])
  assert_eq(get(bound, "tool_count").stringify(), "2")
  let plan = "return local.actp_find(query='*')"
  let pending = cli(["run", plan])
  let id = string(get(pending, "approval_id"))
  ignore(cli(["approve", id]))
  let done = cli(["run", plan, "--approval-id", id])
  assert_eq(string(get(done, "mode")), "ref")
  guard get(cli(["approvals","list"]),"approvals") is Array([entry]) else {fail("missing approval")}
  assert_eq(string(get(entry,"approval_id")),id)
  assert_eq(string(get(entry,"status")),"CONSUMED")
  let b = @actp.Broker::new()
  defer b.close()
  for i in 0..<500 {
    b.register(
      "logs.query_" + i.to_string(),
      async fn(_) {
        @async.pause()
        []
      },
      summary="query logs",
    )
  }
  for _ in 0..<100 {
    ignore(b.find("logs", k=5))
  }
  let report : Json = {
    "http_calls": 100,
    "stdio_tools": 2,
    "discovery_tools": 500,
    "discovery_queries": 100,
    "elapsed_ms": Json::number((@env.now() - start).to_double()),
    "benchmark": cli(["bench"]),
  }
  println(report.stringify())
}
