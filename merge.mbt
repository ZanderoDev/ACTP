///|
#external
priv type Yaml

///|
#borrow(buf)
extern "C" fn yaml_open(buf : Bytes) -> Yaml = "actp_yaml_open"

///|
extern "C" fn Yaml::next(self : Yaml) -> Int32 = "actp_yaml_next"

///|
extern "C" fn Yaml::scalar(self : Yaml) -> Bytes = "actp_yaml_scalar"

///|
extern "C" fn Yaml::plain(self : Yaml) -> Bool = "actp_yaml_plain"

///|
extern "C" fn Yaml::close(self : Yaml) -> Unit = "actp_yaml_free"

// libyaml event numbers: scalar 6, sequence 7/8, mapping 9/10.
// Reject aliases and duplicate keys instead of expanding them during edits.

///|
fn Yaml::value(self : Yaml, event : Int32, depth : Int32) -> Json raise {
  guard depth < 128 else { fail("CONFIG_DEPTH") }
  match event {
    6 => {
      let s = @utf8.decode(self.scalar())
      if self.plain() && ["", "~", "null", "Null", "NULL"].contains(s) {
        @json.null
      } else {
        js(s)
      }
    }
    7 => {
      let a = []
      while true {
        let e = self.next()
        if e == 8 {
          break
        }
        a.push(self.value(e, depth + 1))
      }
      Json::array(a)
    }
    9 => {
      let m = Map([])
      while true {
        let e = self.next()
        if e == 10 {
          break
        }
        guard e == 6 else { fail("CONFIG_KEY") }
        let k = @utf8.decode(self.scalar())
        guard k != "<<" && !m.contains(k) else { fail("CONFIG_DUPLICATE") }
        m[k] = self.value(self.next(), depth + 1)
      }
      Json::object(m)
    }
    _ => fail("CONFIG_YAML")
  }
}

///|
fn config_map(toml : Bool, source : String) -> Map[String, Json] raise {
  if toml {
    return obj(policy_value(@toml.parse(source)))
  }
  let r = yaml_open(@utf8.encode(source))
  defer r.close()
  guard r.next() == 1 else { fail("CONFIG_YAML") }
  let e = r.next()
  if e == 2 {
    return Map([])
  }
  guard e == 3 else { fail("CONFIG_YAML") }
  let v = r.value(r.next(), 0)
  guard r.next() == 4 && r.next() == 2 else { fail("CONFIG_YAML") }
  if v is Null {
    Map([])
  } else {
    obj(v)
  }
}

///|
pub fn merge_client(
  toml : Bool,
  input : String,
  snippet : String,
) -> String raise {
  let original = input.replace_all(old="\r\n", new="\n")
  if original.trim().is_empty() {
    return snippet
  }
  let before = config_map(toml, original)
  let servers = before.get_or_init("mcp_servers", () => Json::empty_object())
  if !toml && servers is Null {
    before["mcp_servers"] = Json::empty_object()
  }
  let entries = obj(before["mcp_servers"])
  let next = obj(config_map(toml, snippet)["mcp_servers"])["actp"]
  let lines = original.split("\n").map(s => s.to_owned()).collect()
  let mut header = -1
  let mut indent = "  "
  if !toml {
    for i, line in lines {
      if line.has_prefix("mcp_servers:") {
        header = i
      } else if header >= 0 &&
        !line.trim().is_empty() &&
        !line.trim().has_prefix("#") {
        let n = line.length() - line.trim_start().length()
        if n > 0 {
          indent = line[:n].to_owned()
        }
        break
      }
    }
  }
  let block = (s : String) => {
    if toml {
      s
    } else {
      s
      .split("\n")
      .filter(x => x.has_prefix("  "))
      .map(x => indent + x[2:].to_owned())
      .collect()
      .join("\n") +
      "\n"
    }
  }
  let mut merged = original.trim_end(chars="\n").to_owned() + "\n\n" + snippet
  if entries.get("actp") is Some(old) {
    let auth = text(
      field(old, if toml { "http_headers" } else { "headers" }),
      "Authorization",
    )
    guard auth.strip_prefix("Bearer actp_gw_") is Some(id) &&
      !id.is_empty() &&
      id
      .to_owned()
      .to_array()
      .iter()
      .all(c => {
        c.is_ascii_alphabetic() || c.is_ascii_digit() || c == '_' || c == '-'
      }) else {
      fail("CONFIG_CUSTOM")
    }
    let prev = block(
      client_config(
        if toml {
          "codex"
        } else {
          "hermes"
        },
        str(field(old, "url")),
        auth[7:].to_owned(),
        "",
      ),
    )
    let padded = "\n" + original + "\n"
    let pattern = "\n" + prev
    guard padded.split(pattern).count() == 2 else { fail("CONFIG_CUSTOM") }
    let replaced = padded.replace_all(old=pattern, new="\n" + block(snippet))
    merged = replaced[1:replaced.length() - 1].to_owned()
  } else if header >= 0 {
    let comment = match lines[header].split_once("#") {
      Some((_, c)) => " #" + c.to_owned()
      None => ""
    }
    lines[header] = "mcp_servers:" + comment + "\n" + block(snippet)
    merged = lines.join("\n")
  } else if toml && entries.is_empty() {
    for i, line in lines {
      let body = line
        .split("#")
        .next()
        .unwrap_or("")
        .to_owned()
        .replace_all(old=" ", new="")
        .replace_all(old="\t", new="")
      if !["mcp_servers={}", "'mcp_servers'={}", "\"mcp_servers\"={}"].contains(
          body,
        ) {
        continue
      }
      let candidate = lines.copy()
      candidate[i] = ""
      let clean = candidate.join("\n")
      let parsed = config_map(true, clean) catch { _ => continue }
      if !parsed.contains("mcp_servers") &&
        config_map(true, original).contains("mcp_servers") {
        merged = clean + "\n\n" + snippet
        break
      }
    }
  }
  entries["actp"] = next
  guard canonical(Json::object(config_map(toml, merged))) ==
    canonical(Json::object(before)) else {
    fail("CONFIG_MERGE")
  }
  merged
}
