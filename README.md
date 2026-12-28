# ACTP for MoonBit

[Bahasa Indonesia](README.id.md) · [Migration coverage](MIGRATION.md) · [Protocol draft](https://datatracker.ietf.org/doc/draft-mufid-actp/)

ACTP runs tool calls and data transformations in a single session. The experimental `actp-MoonBit` branch builds a native CLI and a MoonBit library. The CLI runs without Python, Rust, Node.js or Wine.

The [Python reference](https://github.com/ZanderoDev/ACTP/tree/5e0e02b18a87cf407dfc44e5a68cfbe238f279a4) lives in an earlier revision. Review the compatibility limits before moving an existing gateway. A shared home reads Python registry entries, signed persistent capabilities, TOML policies and v1 tokens. New registry homes share SQLite approvals. Existing approvals.json homes keep their separate queue. See [per-test coverage](PARITY.md).

## Install on Debian 13

Install the build dependencies and the [official MoonBit toolchain](https://www.moonbitlang.com/download). Skip the installer if you already have MoonBit with the integrated async packages. This port was tested with `moonc v1.0.0-rc3`. The installer may provide a newer version.

```sh
sudo apt update
sudo apt install -y git curl ca-certificates build-essential libicu-dev libsqlite3-dev libyaml-dev
curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash
export PATH="$HOME/.moon/bin:$HOME/.local/bin:$PATH"
moon version --all
```

Clone into a separate directory. If you already checked out this branch, start with `cd ACTP-MoonBit`. The executable name `actp-moonbit` leaves any existing `actp` command intact.

```sh
git clone --depth 1 --single-branch --branch actp-MoonBit https://github.com/ZanderoDev/ACTP.git ACTP-MoonBit
cd ACTP-MoonBit
moon update && moon check && moon test && moon build --release && install -Dm755 _build/native/release/build/cmd/actp/actp.exe "$HOME/.local/bin/actp-moonbit"
actp-moonbit --version
```

MoonBit uses the `.exe` suffix on Linux too. To keep the commands available in new Bash terminals, add the `export PATH` line above to `~/.bashrc` once.

## Try a plan

Use an empty temporary home so the demo runs independently of your existing tools. The result should include `"val":2`.

```sh
demo_home=$(mktemp -d)
actp-moonbit --home "$demo_home" run 'return logs.query() | filter(level == "ERROR") | count()'
actp-moonbit lang set en
actp-moonbit --help
```

Choose `en` or `id`. The `--lang` flag takes priority over `ACTP_LANG` and the saved preference.

## Connect MCP tools

ACTP stores new catalogs in `registry.db`, persistent capabilities in `cas.db`, and token records in locked JSON files under `~/.actp-moonbit`. Use `--home DIR` or `ACTP_HOME` to choose a private directory. Native sessions are ephemeral by default. Set `cas_mode = "persistent"` under `[gateway]` in `policies.toml` to restore capabilities, registers and extraction budgets. Write caches are process-local.

Replace the example URL with your server. For a trusted local executable, use `actp-moonbit bind --name notes -- /absolute/path/to/notes-mcp` instead. Local servers run with your account permissions.

```sh
actp-moonbit doctor --init
actp-moonbit bind https://example.org/mcp --name notes
actp-moonbit list
actp-moonbit sync --name notes
```

Remove a binding with `actp-moonbit unbind notes`. For stdio, configure your MCP client to launch `actp-moonbit serve --stdio --principal local_dev`. For HTTP, run the following commands and keep the returned `bearer_token` private.

```sh
actp-moonbit tokens create --harness editor --principal local_dev --scopes mcp:native
actp-moonbit serve --port 1400
```

Use `http://127.0.0.1:1400/mcp` for `actp.find` and `actp.run`. The `/mcp/compat` endpoint requires `mcp:compat`. Manage credentials in another terminal with `actp-moonbit tokens list` and `actp-moonbit tokens revoke TOKEN_ID`.

## Policy and approvals

New homes use AutoGate with `UNTRUSTED` output integrity. Unknown verbs and external egress default to `HIGH_SINK`. Use either `policies.toml` or the older MoonBit `policy.json` in a given home. Inspect requests using `actp-moonbit approvals list`. Use `actp-moonbit approve ID` or `actp-moonbit reject ID`. Retry an approved call with its `approval_id` and the same principal, session, tool, arguments, source identity, schema fingerprint and policy revision.

Add this rule to `~/.actp-moonbit/policies.toml` after verifying that the tool only reads data.

```toml
[tools."notes.search"]
risk_level = "READ_ONLY"
allowed_principals = ["local_dev"]
```

External results stay behind a capability reference. If the broker returns register `$0`, use it in the same session. The extractor uses heuristics, so verify important decisions independently.

```text
return q_extract(cap("$0"), schema={"has_error":"bool"})
```

## Verify the build

Run from the repository root after the release build. This checks HTTP authentication, revocation, stdio, approval, discovery and plan execution locally without an API key.

```sh
base="$PWD/_build/native/release/build/cmd"
"$base/qualify/qualify.exe" "$base/actp/actp.exe"
```

## Export the MoonBit project

Create a source ZIP from the current commit, including test fixtures and the documentation client.

```sh
git archive --format=zip --prefix=ACTP-MoonBit/ -o ACTP-MoonBit.zip HEAD -- \
  '*.mbt' '*.mbti' moon.mod moon.pkg '*/moon.mod' '*/moon.pkg' \
  'conformance/*.json' LICENSE NOTICE README.md README.id.md MIGRATION.md
```

To rebuild the browser bundle from the MoonBit sources in `site/`, run `(cd site && moon build --release)` and copy `site/_build/js/release/build/actp_site.js` to `docs/app.js`.

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Use `serve --port 1400 --require-protocol-version` to require the MCP-Protocol-Version header on TCP. The default allows clients without that header. Send `Accept: text/event-stream` for an SSE response. Restart the gateway when changing the CAS mode.

On Linux, use `actp-moonbit serve --uds "$HOME/.actp-moonbit/gateway.sock"` with an existing private directory (0700). The socket path must be unused. HTTP bearer authentication still applies.
