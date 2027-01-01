///|
pub fn estimate_tokens(v : Json) -> Int32 {
  let text = if v is String(s) { s } else { v.stringify() }
  let mut n = 0
  let mut run = 0
  for c in text {
    if c == '_' || [1, 2, 3, 4, 5, 9, 10, 11].contains(category(c)) {
      run += 1
    } else {
      n += (run + 3) / 4
      run = 0
      if !c.is_whitespace() {
        n += 1
      }
    }
  }
  if text == "" {
    0
  } else {
    (n + (run + 3) / 4).max(1)
  }
}

///|
pub fn estimate_bpe_approx(v : Json) -> Int32 {
  let text = if v is String(s) { s } else { v.stringify() }
  (text.char_length() + 3) / 4
}

///|
struct Vault {
  values : Map[String, String]
}

///|
pub fn Vault::new() -> Vault {
  { values: Map([]), }
}

///|
pub fn Vault::store(v : Vault, key : String, value : String) -> Unit raise {
  guard key.has_prefix("vault://") &&
    value != "" &&
    !value.contains_any(chars="\n\r") else {
    fail("INVALID_CREDENTIAL")
  }
  v.values[key] = value
}

///|
pub fn Vault::scrub(v : Vault, data : Json) -> Json raise {
  let secrets = v.values.values().collect()
  secrets.sort_by((a, b) => b.length().compare(a.length()))
  fn redact(s : String) -> String {
    let mut result = s
    for secret in secrets {
      result = result.replace_all(old=secret, new="[REDACTED_VAULT_SECRET]")
    }
    result
  }
  fn walk(x : Json, depth : Int32) -> Json raise {
    guard depth < 128 else { fail("BUDGET_EXCEEDED") }
    match x {
      String(s) => js(redact(s))
      Array(a) => Json::array(a.map(y => walk(y, depth + 1)))
      Object(m) => {
        let out = Map([])
        for k, y in m {
          let key = redact(k)
          guard !out.contains(key) else { fail("REDACTION_COLLISION") }
          out[key] = walk(y, depth + 1)
        }
        Json::object(out)
      }
      _ => x
    }
  }
  walk(data, 0)
}

///|
pub async fn Vault::call(
  v : Vault,
  key : String,
  handler : async (String, Json) -> Json,
  args : Json,
) -> Json {
  guard v.values.get(key) is Some(secret) else { fail("VAULT_SECRET_MISSING") }
  let result = handler(secret, args) catch { _ => fail("HANDLER_ERROR") }
  v.scrub(result)
}
