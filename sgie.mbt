///|
let concepts : Array[Array[String]] = [
  // C_CI_TEST_BUILD
  [
    "action", "automated", "build", "cd", "ci", "compile", "github", "jenkins", "kick",
    "lint", "pipeline", "pytest", "run", "suite", "test", "trigger", "workflow",
  ],
  // C_DATA_SQL_WAREHOUSE
  [
    "analytics", "bigquery", "database", "db", "metric", "numbers", "postgres", "pull",
    "query", "report", "rows", "select", "snowflake", "sql", "table", "warehouse",
  ],
  // C_DOCS_DESIGN_SPEC
  [
    "architecture", "blueprint", "design", "doc", "docs", "guide", "manual", "proposal",
    "readme", "rfc", "spec", "specification", "wiki", "write", "wrote",
  ],
  // C_FINANCE_REVENUE
  [
    "account", "billing", "charge", "contract", "cost", "customer", "invoice", "money",
    "pay", "paying", "payment", "price", "refund", "renewal", "revenue", "stripe",
    "subscription", "usd",
  ],
  // C_GIT_SOURCE_CODE
  [
    "blame", "branch", "change", "code", "commit", "diff", "git", "history", "merge",
    "pr", "pullrequest", "repo", "repository",
  ],
  // C_INCIDENT_TICKET_BUG
  [
    "broken", "bug", "crash", "create", "error", "file", "incident", "issue", "jira",
    "open", "outage", "report", "ticket", "triage",
  ],
  // C_K8S_INFRA_DEPLOY
  [
    "cluster", "container", "deploy", "deployment", "helm", "k8s", "kubernetes",
    "namespace", "node", "pod", "restart", "rollout", "scale", "service",
  ],
  // C_OBSERVABILITY_PERF
  [
    "cpu", "grafana", "latency", "log", "logs", "memory", "metrics", "p95", "p99",
    "production", "prometheus", "slow", "throughput", "trace",
  ],
  // C_ONCALL_ALERT_PAGE
  [
    "alarm", "alert", "escalate", "notify", "oncall", "p0", "page", "pager", "sev0",
    "slack", "sms", "urgent", "wake",
  ],
  // C_SECURITY_VAULT_KEY
  [
    "auth", "cert", "credential", "encrypt", "key", "kms", "password", "permission",
    "rotate", "secret", "tls", "token", "vault",
  ],
]

///|
fn index_tokens(text : String) -> Array[String] {
  let chars = canonicalize_text(text).to_array()
  let parts = StringBuilder()
  for i, c in chars {
    if !c.is_ascii_alphabetic() && !c.is_ascii_digit() {
      parts.write_char(' ')
      continue
    }
    if i > 0 && c.is_ascii_uppercase() {
      let prev = chars[i - 1]
      if prev.is_ascii_digit() ||
        prev.is_ascii_lowercase() ||
        (
          prev.is_ascii_uppercase() &&
          i + 1 < chars.length() &&
          chars[i + 1].is_ascii_lowercase()
        ) {
        parts.write_char(' ')
      }
    }
    parts.write_char(c)
  }
  parts
  .to_string()
  .to_lower()
  .split(" ")
  .filter(x => x != "")
  .map(x => x.to_owned())
  .collect()
}

///|
priv struct IndexedTool {
  name : String
  size : Int32
  freq : Map[String, Int32]
  grams : Map[String, Bool]
  anchors : Array[Double]
}

///|
struct ACTPSGIEIndex {
  docs : Array[IndexedTool]
  df : Map[String, Int32]
  average : Double
}

///|
pub fn Broker::sgie_index(b : Broker) -> ACTPSGIEIndex {
  let df : Map[String, Int32] = Map([])
  let docs : Array[IndexedTool] = []
  let mut total = 0
  for name, tool in b.tools {
    let fields = [
      name,
      name.split(".").next().unwrap_or("").to_owned(),
      tool.summary,
    ]
    if field(tool.schema, "properties") is Object(props) {
      for key, prop in props {
        fields.push(key)
        fields.push(text(prop, "description"))
        if field(prop, "enum") is Array(items) {
          fields.append(items.map(display))
        }
      }
    }
    let tokens = index_tokens(fields.join(" "))
    let freq : Map[String, Int32] = Map([])
    for t in tokens {
      freq[t] = freq.get(t).unwrap_or(0) + 1
    }
    for t in freq.keys() {
      df[t] = df.get(t).unwrap_or(0) + 1
    }
    total += tokens.length()
    docs.push({
      name,
      size: tokens.length(),
      freq,
      grams: triples(name + " " + tool.summary),
      anchors: [],
    })
  }
  let n = docs.length().max(1).to_double()
  for doc in docs {
    for terms in concepts {
      let mut weight = 0.0
      for t in terms {
        if doc.freq.contains(t) {
          weight += @math.ln_1p(n / (1.0 + df[t].to_double()))
        }
      }
      doc.anchors.push(@math.ln_1p(weight))
    }
  }
  { docs, df, average: (total.to_double() / n).max(1.0), }
}

///|
pub fn ACTPSGIEIndex::search(
  index : ACTPSGIEIndex,
  query : String,
  k~ : Int32 = 5,
) -> Array[String] {
  if k <= 0 {
    return []
  }
  let terms = index_tokens(query)
  let grams = triples(query)
  let anchors = concepts.map(group => {
    group.iter().filter(t => terms.contains(t)).count().to_double()
  })
  let norm = anchors.fold(init=0.0, (s, x) => s + x * x).sqrt().max(1.0)
  let n = index.docs.length()
  let bm = []
  let tri = []
  let anc = []
  for doc in index.docs {
    let mut score = 0.0
    for t in terms {
      if doc.freq.get(t) is Some(count) {
        let df = index.df[t].to_double()
        let tf = count.to_double()
        let idf = @math.ln_1p((n.to_double() - df + 0.5) / (df + 0.5))
        score += idf *
          (
            tf *
            2.2 /
            (
              tf +
              1.2 * (0.25 + 0.75 * doc.size.max(1).to_double() / index.average)
            )
          )
      }
    }
    bm.push(score)
    let overlap = grams.keys().filter(t => doc.grams.contains(t)).count()
    tri.push(
      overlap.to_double() /
      (grams.length() + doc.grams.length() - overlap).max(1).to_double(),
    )
    let mut a = 0.0
    for i, v in anchors {
      a += doc.anchors[i] * (v / norm)
    }
    anc.push(a)
  }
  let scores = Array::make(n, 0.0)
  for
    (values, weight, semantic) in [
      (bm, 1.4, false),
      (tri, 0.6, false),
      (anc, 1.3, true),
    ] {
    let ids = Array::makei(n, i => i)
    ids.mut_view().stable_sort_by((a, b) => values[b].compare(values[a]))
    for rank in 0..<n.min(40) {
      let id = ids[rank]
      if values[id] > (if semantic { 0.15 } else { 0.0 }) {
        scores[id] += weight *
          (if semantic { values[id] } else { 1.0 }) /
          (16 + rank).to_double()
      }
    }
  }
  let ids = Array::makei(n, i => i)
  ids.sort_by((a, b) => {
    if scores[a] == scores[b] {
      lexical(index.docs[a].name, index.docs[b].name)
    } else {
      scores[b].compare(scores[a])
    }
  })
  ids.iter().take(k).map(i => index.docs[i].name).collect()
}
