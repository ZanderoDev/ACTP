///|
pub fn vmp_v2_kernel() -> Json {
  [
    {
      "name": "vmp.resolve",
      "description": "Search available tools by keyword or '*' for namespace index.",
      "parameters": {
        "type": "object",
        "properties": {
          "query": { "type": "string" },
          "detail": { "type": "string", "enum": ["index", "summary", "full"] },
          "limit": { "type": "integer" },
        },
        "required": ["query"],
      },
    },
    {
      "name": "vmp.dispatch",
      "description": "Execute a JSON Micro-DAG of tool calls and lenses with ref:// out-of-band handles.",
      "parameters": {
        "type": "object",
        "properties": {
          "steps": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "id": { "type": "string" },
                "kind": { "type": "string", "enum": ["tool", "lens"] },
                "tool": { "type": "string" },
                "args": { "type": "object" },
                "ops": { "type": "array" },
              },
              "required": ["id", "kind"],
            },
          },
          "approval_token": { "type": "string" },
        },
        "required": ["steps"],
      },
    },
    {
      "name": "vmp.peek",
      "description": "Read a bounded slice or line range from a ref:// handle.",
      "parameters": {
        "type": "object",
        "properties": {
          "handle": { "type": "string" },
          "offset": { "type": "integer" },
          "limit": { "type": "integer" },
        },
        "required": ["handle"],
      },
    },
  ]
}

///|
pub fn code_mode_kernel() -> Json {
  [
    {
      "name": "tools.search",
      "description": "Search available tool APIs by keyword.",
      "parameters": {
        "type": "object",
        "properties": { "query": { "type": "string" } },
        "required": ["query"],
      },
    },
    {
      "name": "code.execute",
      "description": "Run Python code inside a sandbox with registered tool bindings.",
      "parameters": {
        "type": "object",
        "properties": { "code": { "type": "string" } },
        "required": ["code"],
      },
    },
  ]
}

///|
pub fn tool_search_kernel() -> Json {
  [
    {
      "name": "tool_search",
      "description": "Deferred tool loader. Returns full JSON schemas for matching tools.",
      "parameters": {
        "type": "object",
        "properties": { "query": { "type": "string" } },
        "required": ["query"],
      },
    },
  ]
}

///|
#derive(ToJson)
pub(all) struct TurnTrace {
  uncached_in : Int32
  cached_in : Int32
  output : Int32
}

///|
pub struct RunMetrics {
  architecture : String
  workload : String
  tokenizer : String
  turns : Int32
  total_uncached_in : Int32
  total_cached_in : Int32
  total_output : Int32
  effective_cost : Double
}

///|
pub fn compute_effective_cost(
  turns : Array[TurnTrace],
  alpha~ : Double = 0.1,
  beta~ : Double = 5.0,
) -> Double {
  turns.fold(init=0.0, (cost, t) => {
    cost +
    (
      t.uncached_in.to_double() +
      t.cached_in.to_double() * alpha +
      t.output.to_double() * beta
    )
  })
}

///|
pub fn simulate_append_only_conversation(
  prefix : Int32,
  steps : Array[(Int32, Int32)],
  final_answer : Int32,
  cache : Bool,
) -> Array[TurnTrace] {
  let traces = []
  let mut cached = 0
  let mut delta = prefix
  for (call, response) in steps {
    traces.push({ uncached_in: delta, cached_in: cached, output: call, })
    if cache {
      cached += delta
      delta = 0
    }
    delta += call + response
  }
  traces.push({ uncached_in: delta, cached_in: cached, output: final_answer, })
  traces
}

///|
pub fn make_run_metrics(
  architecture : String,
  workload : String,
  tokenizer : String,
  traces : Array[TurnTrace],
) -> RunMetrics {
  {
    architecture,
    workload,
    tokenizer,
    turns: traces.length(),
    total_uncached_in: traces.fold(init=0, (n, t) => n + t.uncached_in),
    total_cached_in: traces.fold(init=0, (n, t) => n + t.cached_in),
    total_output: traces.fold(init=0, (n, t) => n + t.output),
    effective_cost: (compute_effective_cost(traces) * 10.0).round() / 10.0,
  }
}

///|
pub impl ToJson for RunMetrics with fn to_json(m) {
  {
    "architecture": js(m.architecture),
    "workload": js(m.workload),
    "tokenizer": js(m.tokenizer),
    "turns": @json.to_json(m.turns),
    "total_uncached_in": @json.to_json(m.total_uncached_in),
    "total_cached_in": @json.to_json(m.total_cached_in),
    "total_output": @json.to_json(m.total_output),
    "effective_cost": Json::number(
      m.effective_cost,
      repr=decimal_seconds(m.effective_cost),
    ),
  }
}
