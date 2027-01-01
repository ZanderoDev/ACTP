///|
fn triples(s : String) -> Map[String, Bool] {
  let a = ("  " + s.to_lower() + "  ").to_array()
  let out = Map([])
  for i in 0..<(a.length() - 2) {
    out[String::from_array(a[i:i + 3].to_owned())] = true
  }
  out
}

///|
fn rank_tools(
  b : Broker,
  names : Array[String],
  query : String,
) -> Array[String] {
  let synonyms : Map[String, Array[String]] = {
    "bug": ["ticket", "issue", "incident"],
    "report": ["ticket", "create", "log"],
    "issue": ["ticket", "incident", "bug"],
    "bash": ["shell", "exec", "cmd"],
    "run": ["exec", "shell", "dispatch"],
    "scrape": ["web", "fetch", "http"],
    "secret": ["vault", "credential", "key"],
    "invoice": ["billing", "charge", "payment"],
    "pod": ["k8s", "cluster", "container"],
    "deploy": ["k8s", "release", "rollout"],
    "commit": ["git", "repo", "branch"],
    "alert": ["pager", "notify", "oncall"],
  }
  let terms : Map[String, Double] = Map([])
  for term in words(query.to_lower()) {
    terms[term] = 1.0
    for extra in synonyms.get(term).unwrap_or([]) {
      if !terms.contains(extra) {
        terms[extra] = 0.7
      }
    }
  }
  let df : Map[String, Int32] = Map([])
  let mut total = 0
  let docs = names.map(name => {
    let ns = name.split(".").next().unwrap_or("").to_owned()
    let body = (name + " " + ns + " " + b.tools[name].summary).to_lower()
    let tokens = words(body)
    total += tokens.length()
    let tf : Map[String, Int32] = Map([])
    for w in tokens {
      tf[w] = tf.get(w).unwrap_or(0) + 1
    }
    for w in terms.keys() {
      if body.contains(w) {
        df[w] = df.get(w).unwrap_or(0) + 1
        if !tf.contains(w) {
          tf[w] = 1
        }
      }
    }
    (name, tf, tokens.length())
  })
  let n = names.length().max(1).to_double()
  let avg = (total.to_double() / n).max(1.0)
  let semantic = if b.scorer is Some(score) {
    score(query, names.copy())
  } else {
    Map([])
  }
  let search = triples(query)
  let scores : Map[String, Double] = Map([])
  for doc in docs {
    let (name, tf, size) = doc
    let lower = name.to_lower()
    let mut score = if lower == query.to_lower() { 100.0 } else { 0.0 }
    for term, weight in terms {
      if tf.get(term) is Some(count) {
        let freq = count.to_double()
        let idf = @math.ln((n + 1.0) / (df[term].to_double() + 0.5))
        let bm25 = idf *
          freq *
          2.2 /
          (freq + 1.2 * (0.25 + 0.75 * size.to_double() / avg))
        score += bm25 * weight * (if lower.contains(term) { 2.2 } else { 1.0 })
      }
    }
    let grams = triples(name + " " + b.tools[name].summary)
    let overlap = search.keys().filter(k => grams.contains(k)).count()
    score += 1.5 *
      overlap.to_double() /
      (grams.length() + search.length() - overlap).to_double()
    score += 6.0 * semantic.get(name).unwrap_or(0.0)
    if score > 0.15 {
      scores[name] = score
    }
  }
  let ranked = scores.keys().collect()
  ranked.sort_by(lexical)
  ranked.mut_view().stable_sort_by((a, c) => scores[c].compare(scores[a]))
  ranked
}

///|
fn printable_name(s : String, limit : Int32) -> Bool {
  s != "" &&
  s.length() <= limit &&
  s.to_array().iter().all(c => c >= ' ' && (c < '\u{007f}' || c > '\u{009f}'))
}

///|
fn public_schema(schema : Json) -> Json {
  guard schema is Object(m) else {
    return if schema is True || schema is False {
      schema
    } else {
      Json::empty_object()
    }
  }
  let out = Map([])
  for key, v in m {
    match key {
      "type"
      | "minimum"
      | "maximum"
      | "exclusiveMinimum"
      | "exclusiveMaximum"
      | "minLength"
      | "maxLength"
      | "minItems"
      | "maxItems"
      | "minProperties"
      | "maxProperties"
      | "uniqueItems"
      | "multipleOf"
      | "minContains"
      | "maxContains"
      | "$schema" => out[key] = v
      "$ref" =>
        if v is String(s) && printable_name(s, 256) && s.has_prefix("#") {
          out[key] = v
        }
      "required" =>
        if v is Array(a) {
          out[key] = Json::array(
            a.filter(x => x is String(s) && printable_name(s, 128)),
          )
        }
      "properties" | "$defs" | "definitions" | "dependentSchemas" =>
        if v is Object(props) {
          let safe = Map([])
          for k, child in props {
            if printable_name(k, 128) {
              safe[k] = public_schema(child)
            }
          }
          out[key] = Json::object(safe)
        }
      "anyOf"
      | "oneOf"
      | "allOf"
      | "prefixItems"
      | "items"
      | "additionalItems"
      | "additionalProperties"
      | "contains"
      | "propertyNames" =>
        out[key] = if v is Array(a) {
          Json::array(a.map(public_schema))
        } else {
          public_schema(v)
        }
      _ => ()
    }
  }
  Json::object(out)
}

///|
fn type_name(v : Json) -> String {
  match v {
    String("string") => "str"
    String("integer") => "int"
    String("boolean") => "bool"
    String("array") => "list"
    String("object") => "obj"
    String(s) => s
    Array(a) => a[:(4).min(a.length())].to_owned().map(type_name).join("|")
    _ => "any"
  }
}

///|
fn signature(name : String, t : Tool, external : Bool) -> String {
  let parts = []
  if field(t.schema, "properties") is Object(props) {
    for k, v in props {
      if !(v is Object(_)) || !printable_name(k, 128) {
        continue
      }
      let optional = if field(t.schema, "required") is Array(req) &&
        req.contains(js(k)) {
        ""
      } else {
        "?"
      }
      let kind = if field(v, "enum") is Array(a) {
        if external {
          "enum"
        } else {
          a[:(5).min(a.length())].to_owned().map(display).join("|")
        }
      } else {
        type_name(field(v, "type"))
      }
      parts.push(k + optional + ":" + kind)
    }
  }
  name +
  "(" +
  parts.join(",") +
  ")->" +
  t.return_type +
  " !" +
  ["R", "W", "H"][t.risk] +
  (if external { " [UNTRUSTED]" } else { "" })
}

///|
pub fn Broker::find(
  b : Broker,
  query : String,
  detail~ : String = "compact",
  k~ : Int32 = 5,
  ns_filter~ : String = "",
) -> Json raise {
  guard ["catalog", "compact", "full"].contains(detail) &&
    (b.home == "" || k <= 100) else {
    fail("INVALID_PARAMS")
  }
  let names = b.tools
    .keys()
    .filter(n => ns_filter == "" || n.has_prefix(ns_filter + "."))
    .collect()
  let limit = k.max(0)
  let out = Json::empty_object()
  let result = obj(out)
  let mut tainted = false
  if query.trim() == "*" || detail == "catalog" {
    let catalog = Map([])
    for name in names {
      let ns = name.split(".").next().unwrap_or("").to_owned()
      let row = obj(catalog.get_or_init(ns, () => { "c": 0, "s": [] }))
      row["c"] = @json.to_json(integer(row["c"]) + 1)
      let sample = arr(row["s"])
      if sample.length() < limit {
        sample.push(js(name))
      }
      if field(b.snapshot, ns) is Object(_) ||
        b.tools[name].untrusted_metadata ||
        (
          b.tools[name].egress == "EXTERNAL_UNVERIFIED" &&
          b.tools[name].output.level == 2
        ) {
        row["untrusted"] = true
        tainted = true
      }
    }
    result["m"] = "cat"
    result["n"] = @json.to_json(names.length())
    result["ns"] = Json::object(catalog)
  } else {
    let ranked = rank_tools(b, names, query)
    let items : Array[Json] = []
    for name in ranked[:limit.min(ranked.length())] {
      let t = b.tools[name]
      let external = field(
          b.snapshot,
          name.split(".").next().unwrap_or("").to_owned(),
        )
        is Object(_) ||
        t.untrusted_metadata ||
        (t.egress == "EXTERNAL_UNVERIFIED" && t.output.level == 2)
      tainted = tainted || external
      if detail == "full" {
        let summary = clean_summary(t.summary)
        items.push({
          "name": js(name),
          "summary": js(
            if external {
              String::from_array(
                summary[:(160).min(summary.length())].to_owned(),
              )
            } else {
              t.summary
            },
          ),
          "schema": if external {
            public_schema(t.schema)
          } else {
            t.schema
          },
          "hash": js(
            hash(
              ascii_json(
                cas_json({
                  "name": js(name),
                  "summary": js(t.summary),
                  "input_schema": t.schema,
                }),
              ),
            )[:16].to_owned(),
          ),
          "risk": js(["READ_ONLY", "LOW_WRITE", "HIGH_SINK"][t.risk]),
          "egress": js(t.egress),
          "integrity": js(["TRUSTED", "ENDORSED", "UNTRUSTED"][t.output.level]),
          "untrusted_metadata": Json::boolean(external),
        })
      } else {
        items.push(js(signature(name, t, external)))
      }
    }
    result["m"] = js(if detail == "full" { "full" } else { "c" })
    result["t"] = Json::array(items)
  }
  if tainted {
    b.tainted = true
    result["control_plane_taint"] = "UNTRUSTED"
    if detail != "full" || query.trim() == "*" {
      result["untrusted_metadata"] = true
    }
  }
  out
}

///|
fn clean_summary(text : String) -> Array[Char] {
  let out = StringBuilder()
  let mut control = false
  for ch in text {
    if ch < ' ' || ch == '\u{007f}' {
      if !control {
        out.write_char(' ')
      }
      control = true
    } else {
      control = false
      out.write_char(ch)
    }
  }
  out.to_string().trim().to_owned().to_array()
}

///|
fn Broker::suggest_tools(b : Broker, missing : String) -> Array[String] {
  let target = triples(missing)
  let scores = b.tools
    .keys()
    .map(name => {
      let grams = triples(name)
      let common = grams.keys().filter(g => target.contains(g)).count()
      (
        name,
        common.to_double() /
        (target.length() + grams.length() - common).max(1).to_double(),
      )
    })
    .collect()
  scores.sort_by((x, y) => {
    if x.1 == y.1 {
      lexical(y.0, x.0)
    } else {
      y.1.compare(x.1)
    }
  })
  scores.iter().take(2).map(x => x.0).collect()
}
