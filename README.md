# ACTP for MoonBit

[Indonesian guide](README.id.md) · [Migration coverage](MIGRATION.md) · [Protocol draft](https://datatracker.ietf.org/doc/draft-mufid-actp/) · [Reference implementation](https://github.com/ZanderoDev/ACTP/tree/5e0e02b18a87cf407dfc44e5a68cfbe238f279a4)

This experimental branch retains the original Python sources for comparison and builds ACTP as a native executable and a MoonBit library. The broker parses a small plan language, invokes registered tools and keeps intermediate values inside a session. The native target uses the MoonBit core library and the system C compiler. No Python interpreter, Node runtime or Rust compiler is needed to run ACTP.

## Build and run on Linux

Use a recent [MoonBit toolchain](https://www.moonbitlang.com/download) with the integrated core async packages. Development used moon 0.1.20261218.

```sh
git clone --branch actp-MoonBit --single-branch https://github.com/ZanderoDev/ACTP.git
cd ACTP
moon check
moon test
moon build --release
base="$PWD/_build/native/release/build/cmd"
install -Dm755 "$base/actp/actp.exe" "$HOME/.local/bin/actp"
export PATH="$HOME/.local/bin:$PATH"
actp run 'return logs.query() | filter(level == "ERROR") | count()'
```

The demo returns a JSON object with `"val":2`. The compiler uses an `.exe` suffix on Linux too. The demo tools are available in `run` and `stdio` when there are no bindings.

## Export just the MoonBit project

Run the following command from a checkout of this branch. The archive contains the native broker, CLI, qualification executable sources, documentation client sources, test fixtures and license. It can be built in a fresh directory without any reference code.

```sh
git archive --format=zip --prefix=ACTP-MoonBit/ -o ACTP-MoonBit.zip HEAD -- \
  '*.mbt' '*.mbti' moon.mod moon.pkg '*/moon.mod' '*/moon.pkg' \
  'conformance/*.json' LICENSE NOTICE README.md README.id.md MIGRATION.md
```

Set the CLI language with `actp lang set id` or `actp lang set en`. The `--lang` flag overrides `ACTP_LANG`, which takes precedence over the saved choice.

## Use a gateway

```sh
actp doctor --init
actp serve --stdio
```

For a local HTTP client, create a scoped credential and keep the returned `bearer_token` private.

```sh
actp tokens create --harness editor --principal local_dev --scopes mcp:native
actp serve --port 1400
```

Use `http://127.0.0.1:1400/mcp` for `actp.find` and `actp.run`. The separate `/mcp/compat` endpoint requires the `mcp:compat` scope. Use `actp tokens list` and `actp tokens revoke TOKEN_ID` to manage credentials.

Bind a trusted local executable with `actp bind --name notes -- /absolute/path/to/notes-mcp` or supply an HTTPS endpoint with `actp bind https://example.org/mcp --name notes`. Replace the example before running. Local servers execute with the account's permissions. Use `actp list`, `actp sync --name notes`, and `actp unbind notes` to manage the catalog.

## Data and policy

State defaults to `~/.actp-moonbit`. Use `--home DIR` or `ACTP_HOME` to select a private directory. Keep this separate from old ACTP homes. Bindings, tokens and approvals use locked JSON files. Session handles, capability keys and the write cache are ephemeral.

Bound tools default to HIGH_SINK and UNTRUSTED. Inspect the exact action with `actp approvals list`, then use `actp approve ID` or `actp reject ID`. A retry must match the principal, session, registry and policy revision, tool name and arguments. Only lower risk for a tool whose behavior you have verified. An example `policy.json` for a read-only tool follows.

```json
{
  "notes.search": {
    "risk": "READ_ONLY",
    "principals": ["local_dev"],
    "readers": ["local_dev"],
    "egress": "notes"
  }
}
```

External output stays behind a capability reference. Within the same session, use a returned register such as `$0` in a finite extraction plan.

```text
return q_extract(cap("$0"), schema={"has_error":"bool"})
```

The built-in extractor uses heuristics. Validate important decisions independently.

## Verification

```sh
base="$PWD/_build/native/release/build/cmd"
"$base/qualify/qualify.exe" "$base/actp/actp.exe"
```

The qualification executable creates an isolated home, runs a loopback HTTP gateway, checks authentication and revocation, binds a subprocess over stdio, exercises approval and performs discovery and plan benchmarks. It needs no third-party API key.

The documentation client is authored in `site/*.mbt`. To regenerate the browser bundle, run `(cd site && moon build --release)` and copy `site/_build/js/release/build/actp_site.js` to `docs/app.js`. DOM and Canvas calls use MoonBit's JavaScript foreign-function interface.

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
