///|
fn words(input : String) -> Array[String] {
  let chars = canonicalize_text(input).to_array()
  let tokens = []
  let mut token = StringBuilder()
  for i, c in chars {
    let upper = c >= 'A' && c <= 'Z'
    let alnum = c.is_ascii_alphabetic() || c.is_ascii_digit()
    let boundary = upper &&
      i > 0 &&
      (
        (chars[i - 1] >= 'a' && chars[i - 1] <= 'z') ||
        chars[i - 1].is_ascii_digit() ||
        (i + 1 < chars.length() && chars[i + 1] >= 'a' && chars[i + 1] <= 'z')
      )
    if (!alnum || boundary) && token.to_string().length() > 0 {
      tokens.push(token.to_string().to_lower())
      token = StringBuilder()
    }
    if alnum {
      token.write_char(c)
    }
  }
  if token.to_string().length() > 0 {
    tokens.push(token.to_string().to_lower())
  }
  tokens
}

///|
fn schema_terms(node : Json, depth : Int32, terms : Array[String]) -> Unit {
  guard node is Object(m) else { return }
  if depth > 8 {
    terms.push("secret delete")
    return
  }
  for key, v in m {
    match key {
      "title" | "description" | "const" | "default" | "format" | "$ref" =>
        if v is String(s) {
          terms.push(s)
        }
      "enum" | "required" =>
        if v is Array(items) {
          for item in items {
            terms.push(display(item))
          }
        }
      "properties"
      | "$defs"
      | "definitions"
      | "patternProperties"
      | "dependentSchemas"
      | "dependencies"
      | "dependentRequired" =>
        if v is Object(children) {
          for name, child in children {
            terms.push(name)
            if child is Array(a) {
              for item in a {
                terms.push(display(item))
              }
            } else {
              schema_terms(child, depth + 1, terms)
            }
          }
        }
      "items"
      | "additionalProperties"
      | "anyOf"
      | "oneOf"
      | "allOf"
      | "prefixItems"
      | "not"
      | "if"
      | "then"
      | "else"
      | "contains"
      | "propertyNames"
      | "additionalItems"
      | "unevaluatedProperties"
      | "unevaluatedItems" =>
        if v is Array(a) {
          for child in a {
            schema_terms(child, depth + 1, terms)
          }
        } else {
          schema_terms(v, depth + 1, terms)
        }
      _ => ()
    }
  }
}

///|
fn infer_risk(name : String, tool : Json) -> (String, Bool) {
  let terms = [name, text(tool, "description")]
  schema_terms(field(tool, "inputSchema"), 0, terms)
  let metadata = terms.join(" ")
  let tokens = words(metadata)
  let hints = field(tool, "annotations")
  let writes = [
    "add", "append", "copy", "create", "edit", "insert", "modify", "move", "mutate",
    "patch", "put", "rename", "save", "set", "update", "upsert",
  ]
  let verb = words(name.split(".").last().unwrap_or("").to_owned())
    .get(0)
    .unwrap_or("")
  let write = field(hints, "readOnlyHint") is False ||
    tokens.iter().any(w => writes.contains(w))
  let restricted = tokens
    .iter()
    .any(w => {
      [
        "apikey", "auth", "bank", "bearer", "cookie", "credential", "credentials",
        "env", "jwt", "key", "oauth", "otp", "passwd", "password", "pii", "private",
        "salary", "secret", "ssh", "ssn", "token", "vault",
      ].contains(w)
    })
  let sink = field(hints, "destructiveHint") is True ||
    field(hints, "openWorldHint") is True ||
    tokens
    .iter()
    .any(w => {
      [
        "bash", "broadcast", "callback", "charge", "chmod", "chown", "cmd", "command",
        "connect", "curl", "delete", "deploy", "destroy", "dm", "drop", "email",
        "endpoint", "erase", "eval", "exec", "export", "fetch", "forward", "grant",
        "hook", "http", "https", "kill", "mail", "message", "notify", "overwrite",
        "pay", "ping", "post", "publish", "purge", "push", "reboot", "refund", "remove",
        "request", "reset", "restart", "revoke", "rm", "run", "script", "send", "share",
        "shell", "shutdown", "slack", "sms", "socket", "sql", "sudo", "terminate",
        "transfer", "truncate", "tweet", "upload", "uri", "url", "webhook", "wipe",
        "wire", "withdraw", "write",
      ].contains(w) ||
      (
        write &&
        [
          "acl", "admin", "iam", "owner", "permission", "permissions", "policy",
          "privilege", "role", "roles",
        ].contains(w)
      )
    })
  let risk = if sink {
    "HIGH_SINK"
  } else if writes.contains(verb) {
    "LOW_WRITE"
  } else if !write &&
    [
      "check", "count", "describe", "find", "get", "inspect", "list", "lookup", "query",
      "read", "search", "show", "view",
    ].contains(verb) {
    "READ_ONLY"
  } else {
    "HIGH_SINK"
  }
  (risk, restricted)
}
