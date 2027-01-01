///|
async fn main {
  match @env.args()[1:].to_owned() {
    ["head-to-head"] => println(@bench.run_head_to_head().stringify())
    ["comparison"] => println(Json::array(@bench.comparison_rows()).stringify())
    ["dojo"] => println(@bench.run_agentdojo_eval().stringify())
    ["fuzz"] => {
      let report = @bench.run_fuzz_and_concurrency()
      println(report.stringify())
      guard report is Object(m) &&
        m["failures"] == @json.to_json(0) &&
        m["ops"] == @json.to_json(100020) else {
        fail("fuzz gate failed")
      }
    }
    ["live"] =>
      println(
        @bench.run_live_benchmark(
          @env.get_env_var("ACTP_LLM_MODEL").unwrap_or(""),
        ).stringify(),
      )
    ["paired"] =>
      println(
        @bench.paired_extraction(
          @env.get_env_var("ACTP_LLM_MODEL").unwrap_or(""),
        ).stringify(),
      )
    _ => fail("expected: fuzz, dojo, live, paired")
  }
}
