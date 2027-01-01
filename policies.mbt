///|
fn policy_value(value : @toml.TomlValue) -> Json raise {
  match value {
    TomlString(s) => js(s)
    TomlInteger(i) => Json::number(i.to_double(), repr=i.to_string())
    TomlBoolean(b) => Json::boolean(b)
    TomlArray(items) => Json::array(items.map(policy_value))
    TomlTable(table) => {
      let out = Map([])
      for k, v in table {
        out[k] = policy_value(v)
      }
      Json::object(out)
    }
    _ => fail("INVALID_POLICY")
  }
}

///|
fn section(data : Json, name : String) -> Json raise {
  obj(data).get(name).unwrap_or(Json::empty_object())
}

///|
fn check_settings(data : Json, keys : Array[String]) -> Unit raise {
  for k, v in obj(data) {
    guard keys.contains(k) else { fail("INVALID_POLICY") }
    let valid = match k {
      "port" | "cas_ttl_sec" | "approval_ttl_sec" => {
        let n = integer(v)
        n > 0 && n <= (if k == "port" { 65535 } else { 31536000 })
      }
      "cas_mode" => ["persistent", "ephemeral"].contains(str(v))
      "default_integrity" => ["TRUSTED", "UNTRUSTED"].contains(str(v))
      "mcp_default_risk" | "risk_level" =>
        ["READ_ONLY", "LOW_WRITE", "HIGH_SINK"].contains(str(v))
      "use_autogate" => v is True || v is False
      "host" | "egress_principal" => !str(v).trim().is_empty()
      "allowed_principals" | "denied_principals" =>
        arr(v).iter().all(x => x is String(s) && !s.trim().is_empty())
      "value_guards" => {
        for item in arr(v) {
          let g = obj(item)
          guard g
            .keys()
            .all(key => ["arg", "op", "ref", "ref_key", "value"].contains(key)) &&
            text(item, "arg") != "" &&
            g.contains("ref") != g.contains("value") &&
            (!g.contains("ref") || text(item, "ref") != "") &&
            (
              !g.contains("ref_key") ||
              (g.contains("ref") && field(item, "ref_key") is String(_))
            ) else {
            fail("INVALID_POLICY")
          }
          let operand = field(item, "value")
          let valid_op = match text(item, "op") {
            "==" | "!=" => true
            "in" => g.contains("ref") || operand is Array(_)
            "startswith" => g.contains("ref") || operand is String(_)
            ">" | "<" | ">=" | "<=" =>
              g.contains("ref") || operand is Number(_, ..)
            _ => false
          }
          guard valid_op else { fail("INVALID_POLICY") }
        }
        true
      }
      _ => v is Object(_)
    }
    guard valid else { fail("INVALID_POLICY") }
  }
}

///|
fn valid_namespace(ns : String) -> Bool {
  name_ok(ns) &&
  ns.length() <= 48 &&
  !ns.has_prefix("_") &&
  ns.to_lower() != "actp" &&
  ![
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from",
    "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass",
    "raise", "return", "try", "while", "with", "yield",
  ].contains(ns)
}

///|
pub fn parse_policy(source : String) -> Json raise {
  let data = policy_value(@toml.parse(source))
  check_settings(data, ["gateway", "defaults", "tools", "namespaces"])
  check_settings(section(data, "gateway"), [
    "host", "port", "cas_mode", "cas_ttl_sec", "approval_ttl_sec",
  ])
  check_settings(section(data, "defaults"), [
    "mcp_default_risk", "use_autogate", "default_integrity", "egress_principal",
  ])
  for kind in ["namespaces", "tools"] {
    let keys = ["risk_level", "allowed_principals", "denied_principals"]
    if kind == "tools" {
      keys.push("value_guards")
    }
    for name, rule in obj(section(data, kind)) {
      let parts = name.split(".").map(x => x.to_owned()).collect()
      guard valid_namespace(parts[0]) &&
        (if kind == "namespaces" {
          parts.length() == 1
        } else {
          parts.length() == 2 && name_ok(parts[1]) && parts[1].length() <= 64
        }) else {
        fail("INVALID_POLICY")
      }
      check_settings(rule, keys)
    }
  }
  { "$toml": data }
}

///|
pub async fn read_policy(home : String) -> Json {
  let path = home + "/policies.toml"
  if owned_mode(c_path(path)) == -1 {
    if @fs.exists(home + "/policy.json") {
      return read_state(home, "policy")
    }
    return parse_policy("")
  }
  guard !@fs.exists(home + "/policy.json") &&
    @fs.kind(path, follow_symlink=false) == Regular &&
    @fs.file_size(path) <= 8388608L else {
    fail("INVALID_POLICY")
  }
  parse_policy(@fs.read_text(path)) catch {
    _ => fail("INVALID_POLICY")
  }
}

///|
fn policy_scopes(data : Json, name : String) -> (Json, Json) {
  let ns = name.split(".").next().unwrap_or("").to_owned()
  (field(field(data, "namespaces"), ns), field(field(data, "tools"), name))
}

///|
pub fn effective_rule(policy : Json, name : String, tool : Json) -> Json {
  let data = field(policy, "$toml")
  if data is Null {
    return field(policy, name)
  }
  let (ns, rule) = policy_scopes(data, name)
  let defaults = field(data, "defaults")
  let auto = !(field(defaults, "use_autogate") is False)
  let (base, restricted) = if auto {
    if field(tool, "$legacy_risk") is String(r) {
      (r, infer_risk(name, tool).1)
    } else {
      infer_risk(name, tool)
    }
  } else {
    (text(defaults, "mcp_default_risk", fallback="HIGH_SINK"), false)
  }
  let legacy = if auto { field(tool, "$legacy_ifc") } else { @json.null }
  {
    "risk": js(
      text(rule, "risk_level", fallback=text(ns, "risk_level", fallback=base)),
    ),
    "value_guards": field(rule, "value_guards"),
    "egress": js(
      if auto {
        text(legacy, "egress_principal", fallback="EXTERNAL_UNVERIFIED")
      } else {
        text(defaults, "egress_principal", fallback="internal_ops")
      },
    ),
    "readers": if field(legacy, "output_readers") is Array(_) {
      field(legacy, "output_readers")
    } else if restricted {
      ["internal_restricted"]
    } else {
      ["*"]
    },
  }
}
