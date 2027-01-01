///|
pub fn client_config(
  client : String,
  url : String,
  token : String,
  original : String,
) -> String raise {
  let version = "2026-07-28"
  let bearer = "Bearer " + token
  let quoted = js(url).stringify()
  let auth = js(bearer).stringify()
  match client {
    "claude" | "vscode" => {
      let root = if original.trim().is_empty() {
        Json::empty_object()
      } else {
        parse_json(original)
      }
      check_request_depth(root, 0)
      let key = if client == "claude" { "mcpServers" } else { "servers" }
      let servers = obj(root).get_or_init(key, () => Json::empty_object())
      obj(servers)["actp"] = {
        "type": "http",
        "url": js(url),
        "headers": {
          "Authorization": js(bearer),
          "MCP-Protocol-Version": js(version),
        },
      }
      root.stringify(indent=2) + "\n"
    }
    "codex" => {
      let snippet = "[mcp_servers.actp]\nurl = " +
        quoted +
        "\nhttp_headers = { Authorization = " +
        auth +
        ", \"MCP-Protocol-Version\" = \"" +
        version +
        "\" }\n"
      merge_client(true, original, snippet)
    }
    "hermes" => {
      let snippet = "mcp_servers:\n  actp:\n    url: " +
        quoted +
        "\n    headers:\n      Authorization: " +
        auth +
        "\n      MCP-Protocol-Version: \"" +
        version +
        "\"\n"
      merge_client(false, original, snippet)
    }
    _ => fail("INVALID_CLIENT")
  }
}

///|
pub async fn install_client(
  home : String,
  client : String,
  mode : String,
  flags : Map[String, String],
) -> Json {
  let user = @fs.realpath(@env.get_env_var("HOME").unwrap_or("."))
  let cwd = @fs.realpath(".")
  let target = match client {
    "claude" => user + "/.claude.json"
    "vscode" => cwd + "/.vscode/mcp.json"
    "codex" => user + "/.codex/config.toml"
    "hermes" => user + "/.hermes/config.yaml"
    _ => fail("INVALID_CLIENT")
  }
  let raw = flags.get("--output").unwrap_or(target)
  let path = if raw.has_prefix("/") {
    raw
  } else if raw.has_prefix("~/") {
    user + raw[1:].to_owned()
  } else {
    cwd + "/" + raw
  }
  guard (path.has_prefix(user + "/") || path.has_prefix(cwd + "/")) &&
    !path.split("/").any(x => x == "..") else {
    fail("INVALID_PATH")
  }
  let base = gateway_url(flags)
  let url = base + (if mode == "native" { "/mcp" } else { "/mcp/compat" })
  let principal = flags.get("--principal").unwrap_or("harness_" + client)
  let apply = flags.contains("--apply")
  let mut original = ""
  if apply {
    guard path.rev_split_once("/") is Some((parent, _)) else {
      fail("INVALID_PATH")
    }
    let mut prefix = ""
    for part in parent.split("/") {
      if part.is_empty() || part == "." {
        continue
      }
      prefix += "/" + part.to_owned()
      if @fs.exists(prefix) {
        guard @fs.kind(prefix, follow_symlink=false) == Directory else {
          fail("INVALID_PATH")
        }
      } else {
        @fs.mkdir(prefix, permission=0o700)
      }
    }
    if @fs.exists(path) {
      guard @fs.kind(path, follow_symlink=false) == Regular &&
        @fs.file_size(path) <= 8388608L else {
        fail("INVALID_PATH")
      }
      original = @fs.read_text(path)
      if client == "hermes" &&
        !flags.contains("--mode") &&
        !original.trim().is_empty() {
        let old = field(
          field(Json::object(config_map(false, original)), "mcp_servers"),
          "actp",
        )
        if old is Object(_) &&
          text(old, "url").has_suffix("/mcp/compat") != (mode == "compat") {
          fail("EXPLICIT_MODE_REQUIRED")
        }
      }
    }
  }
  let issued = token_create(home, principal, client, ["mcp:" + mode])
  let id = text(issued, "token_id")
  let token = text(issued, "bearer_token")
  errdefer @async.protect_from_cancel(async fn() {
    ignore(
      update(home, "tokens", m => {
        m.remove(id)
        true
      }),
    )
  })
  let preview = client_config(
    client,
    url,
    if apply {
      "[redacted]"
    } else {
      token
    },
    "",
  )
  if apply {
    let config = client_config(client, url, token, original)
    let tmp = path + "." + random_id()
    @fs.write_text(
      tmp,
      config,
      permission=0o600,
      create_mode=CreateNew,
      sync=Full,
    )
    errdefer @fs.remove(tmp, allow_missing=true)
    @fs.rename(tmp, path, replace=true)
  }
  {
    "client": js(client),
    "principal_id": js(principal),
    "mode": js(mode),
    "token_id": js(id),
    "written": Json::boolean(apply),
    "target_path": js(path),
    "config_preview": js(preview),
  }
}

///|
fn gateway_url(flags : Map[String, String]) -> String raise {
  let base = flags
    .get("--gateway-url")
    .unwrap_or("http://127.0.0.1:1400")
    .trim_end(chars="/")
    .to_owned()
  guard base.split_once("://") is Some((scheme, body)) &&
    (scheme == "http" || scheme == "https") &&
    !body.is_empty() &&
    !body.has_prefix("/") &&
    !body.has_suffix(":") &&
    !base.contains_any(chars="@?#\\\"<>\u{0060}") &&
    base.to_array().iter().all(c => c > ' ' && c < '\u{007f}') else {
    fail("INVALID_GATEWAY_URL")
  }
  base
}
