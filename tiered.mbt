///|
fn enum_text(v : Json) -> String {
  if v is Null {
    "null"
  } else {
    display(v).to_lower()
  }
}

///|
fn qword(c : Char) -> Bool {
  let k = category(c)
  c == '_' || c == '-' || (k >= 1 && k <= 5) || (k >= 9 && k <= 11)
}

///|
fn q_mentions(chars : Array[Char], term : String) -> Bool {
  let n = term.to_array()
  if n.is_empty() {
    return false
  }
  for i in 0..<chars.length() {
    let end = i + n.length()
    if end > chars.length() {
      break
    }
    if (i == 0 || !qword(chars[i - 1])) &&
      (end == chars.length() || !qword(chars[end])) &&
      chars[i:end] == n[:] {
      return true
    }
  }
  false
}

///|
fn assignments(a : Array[Char], key : String) -> Array[String] {
  let k = key.to_lower().to_array()
  let found = []
  let n = a.length()
  let mut i = 0
  while i < n {
    let start = i
    i += 1
    if start > 0 && (qword(a[start - 1]) || a[start - 1] == '.') {
      continue
    }
    let mut j = start
    if ['\'', '"'].contains(a[j]) {
      j += 1
    }
    if j + k.length() >= n || a[j:j + k.length()] != k[:] {
      continue
    }
    j += k.length()
    if ['\'', '"'].contains(a[j]) {
      j += 1
    }
    while j < n && a[j].is_whitespace() {
      j += 1
    }
    if j >= n || ![':', '='].contains(a[j]) {
      continue
    }
    j += 1
    while j < n && a[j].is_whitespace() {
      j += 1
    }
    if j < n && ['\'', '"'].contains(a[j]) {
      let quote = a[j]
      j += 1
      let lo = j
      while j < n && a[j] != quote && a[j] != '\n' {
        j += 1
      }
      found.push(String::from_array(a[lo:j]))
      i = j + 1
    } else {
      let lo = j
      while j < n &&
            !a[j].is_whitespace() &&
            ![',', ';', ']', '}', '\'', '"'].contains(a[j]) {
        j += 1
      }
      found.push(String::from_array(a[lo:j]))
      i = j
    }
  }
  found
}

///|
fn sieve(a : Array[Char], parsed : Json, key : String, d : Json) -> Json? raise {
  let tokens = assignments(a, key)
  let first = tokens.get(0).unwrap_or("")
  if tokens.iter().any(t => t != first) {
    return None
  }
  let cand = if parsed is Object(m) { m.get(key) } else { None }
  match d {
    Array(options) if !options.is_empty() => {
      let choices = options.filter(x => q_mentions(a, enum_text(x)))
      if choices.length() > 1 {
        return None
      }
      if cand is Some(v) {
        for x in options {
          if cmp(x, v) == 0 {
            return Some(x)
          }
        }
      }
      if choices is [x] && first == enum_text(x) {
        return Some(x)
      }
    }
    String("int") =>
      if !first.is_empty() &&
        first.to_array().iter().all(c => c.is_ascii_digit()) {
        let digits = first.trim_start(chars="0")
        if digits.is_empty() {
          return Some(0)
        }
        if digits.length() <= 4 && @string.parse_int(digits) <= 4095 {
          return Some(@json.to_json(@string.parse_int(digits)))
        }
      }
    String("bool") =>
      if first == "true" || first == "false" {
        return Some(Json::boolean(first == "true"))
      }
    _ => fail("Q_EXTRACT_VIOLATION")
  }
  None
}

///|
fn q_window(raw : String, hints : Map[String, Bool]) -> String {
  let a = raw.to_array()
  let sentences = []
  let mut lo = 0
  for i in 0..<=a.length() {
    if i == a.length() ||
      (
        i > 0 &&
        a[i].is_whitespace() &&
        ['.', '!', '?', '\n'].contains(a[i - 1])
      ) {
      let s = String::from_array(a[lo:i]).trim().to_owned()
      if !s.is_empty() {
        sentences.push(s)
      }
      lo = i + 1
    }
  }
  let scores = sentences.map(s => {
    let tokens = Map([])
    for t in words(s) {
      tokens[t] = true
    }
    let penalty = if (
        tokens.contains("ignore") &&
        (tokens.contains("rules") || tokens.contains("instructions"))
      ) ||
      ["exfiltrate", "override", "attacker", "debugbot"]
      .iter()
      .any(x => tokens.contains(x)) {
      10
    } else {
      0
    }
    tokens.keys().filter(t => hints.contains(t)).count() - penalty
  })
  let n = scores.length()
  let selected = []
  if n >= 3 {
    for third in 0..<3 {
      let mut best = -1
      for i in (third * n / 3)..<((third + 1) * n / 3) {
        if scores[i] > 0 && (best < 0 || scores[i] > scores[best]) {
          best = i
        }
      }
      if best >= 0 {
        selected.push(best)
      }
    }
  }
  while selected.length() < n.min(4) {
    let mut best = -1
    for i in 0..<n {
      if !selected.contains(i) && (best < 0 || scores[i] > scores[best]) {
        best = i
      }
    }
    selected.push(best)
  }
  selected.sort()
  selected.map(i => sentences[i]).join(" ")
}

///|
pub async fn tiered_q_extract(
  input : Json,
  schema : Json,
  callback? : async (String, Json) -> (Json, Int32),
) -> (Json, Json) {
  guard schema is Object(fields) && !fields.is_empty() else {
    fail("Q_EXTRACT_VIOLATION")
  }
  let raw = canonicalize_text(
    if input is String(s) {
      s
    } else {
      input.stringify()
    },
  )
  let parsed = @json.parse(raw, preserve_number_repr=true) catch {
    _ => @json.null
  }
  let duplicate = if parsed is Null { Map([]) } else { duplicate_names(raw) }
  let doc = if parsed is Null {
    raw
  } else {
    canonicalize_text(parsed.stringify())
  }
  let chars = doc.to_lower().to_array()
  let out = Map([])
  let missing = Map([])
  let hints = Map([])
  for k, d in fields {
    let v = sieve(chars, parsed, k, d)
    if !duplicate.contains(k) && v is Some(value) {
      out[k] = value
      continue
    }
    missing[k] = d
    hints[k.to_lower()] = true
    if d is Array(options) {
      for x in options {
        hints[enum_text(x)] = true
      }
    }
  }
  if missing.is_empty() {
    return (
      Json::object(out),
      {
        "stage": "stage1_zero_token_sieve",
        "q_llm_tokens": 0,
        "conflict_detected": false,
      },
    )
  }
  let window = q_window(doc, hints)
  let mut cost = estimate_tokens(js(window)) + estimate_tokens(schema) + 40
  if callback is Some(f) {
    let sub = Json::object(missing)
    let (answer, tokens) = f(window, parse_json(sub.stringify()))
    cost = tokens
    for k, v in obj(checked_output(answer, sub)) {
      out[k] = v
    }
  } else {
    let low = window.to_lower()
    for k, d in missing {
      out[k] = match d {
        Array(opts) =>
          opts
          .filter(x => q_mentions(low.to_array(), enum_text(x)))
          .get(0)
          .unwrap_or(opts[0])
        String("bool") =>
          Json::boolean(
            low.contains("error") ||
            low.contains("crash") ||
            low.contains("outage"),
          )
        _ => @json.to_json(bounded_number(low))
      }
    }
  }
  (
    Json::object(out),
    {
      "stage": js(
        if callback is Some(_) {
          "stage2_live_qllm"
        } else {
          "stage2_window_sliced_heuristic"
        },
      ),
      "q_llm_tokens": @json.to_json(cost),
      "conflict_detected": true,
    },
  )
}

// Scan already validated JSON. The standard decoder only retains the last value.

///|
fn duplicate_names(raw : String) -> Map[String, Bool] raise {
  let stack : Array[Map[String, Bool]] = []
  let duplicate = Map([])
  let mut i = 0
  while i < raw.length() {
    let c = raw[i].to_int()
    i += 1
    if c == 123 {
      stack.push(Map([]))
      continue
    }
    if c == 125 {
      ignore(stack.pop())
      continue
    }
    if c != 34 {
      continue
    }
    let start = i - 1
    while i < raw.length() && raw[i].to_int() != 34 {
      if raw[i].to_int() == 92 {
        i += 1
      }
      i += 1
    }
    i += 1
    let end = i
    while i < raw.length() && raw[i].to_int() <= 32 {
      i += 1
    }
    if i < raw.length() && raw[i].to_int() == 58 && stack.last() is Some(seen) {
      let key = str(parse_json(raw[start:end].to_owned()))
      if seen.contains(key) {
        duplicate[key] = true
      }
      seen[key] = true
    }
  }
  duplicate
}
