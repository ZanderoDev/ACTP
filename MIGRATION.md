# Migration coverage

See [the parity ledger](PARITY.md) for individual definitions and regression methods.

The reference is [ACTP 5e0e02b](https://github.com/ZanderoDev/ACTP/tree/5e0e02b18a87cf407dfc44e5a68cfbe238f279a4). This branch is experimental. Passing the checks below establishes coverage of the listed paths only.

| Area | MoonBit source | Scope |
| --- | --- | --- |
| Parser and planning | ir.mbt, verify.mbt | Assignments, literals, nested calls, bounded preflight, optional strict types and row limits |
| Evaluation | broker.mbt, pipes.mbt, regex.mbt | Eight pipeline operators, filter/count fusion, branching, templates, finite extraction, labels and budgets |
| Capabilities | cas.mbt | Session HMAC, registers, bounded RAM, anonymous file spill on Linux |
| Tools | schema.mbt, guards.mbt, extensions.mbt | JSON Schema subset, local references, value guards, credential redaction, token estimates |
| Side effects | auth.mbt, saga.mbt | Approval claims, cached writes, uncertain outcomes, optional compensation callbacks |
| Gateway | gateway.mbt, transport.mbt, registry.mbt, discovery.mbt | MCP over stdio and loopback HTTP, upstream SSE, catalog revisions and scoped tokens |
| CLI and checks | cli.mbt, i18n.mbt, cmd/actp, cmd/qualify | English and Indonesian CLI preferences, local commands, client config for Claude, VS Code, Codex and Hermes, SkillForge previews and namespace generation, subprocess and HTTP qualification |
| Documentation | site | MoonBit JS target, browser bindings and compiled static bundle |

## Test provenance

- The original 15 plans in `conformance/cases.json` remain unchanged.
- `conformance/differential.json` records 128 deterministic plans evaluated by the original Python broker. The test runs them with default and strict/fused settings.
- `conformance/schemas.json` contains the 40 valid and invalid inputs from eight schema suites in the original MCP bridge tests.
- The differential schema suite includes 128 additional comparisons with Draft202012Validator. Numeric plans and portable control escapes have separate fixtures in conformance/.
- MoonBit tests also cover register isolation, guard enforcement, signed numbers, regex control characters, write retry, compensation, spill cleanup, token revocation, approval matching, incremental discovery and framed SSE.

## Compatibility limits

Commit [9e8dc1e](https://github.com/ZanderoDev/ACTP/commit/9e8dc1e25f9ad69a32238ac1af9e2b4f92d84dd1) removed 68 legacy files from this branch. The Python package, original tests, benchmark drivers, verification tools, Rust harness and shell runner remain available in the reference revision linked above. The MoonBit implementation runs independently. The original 273 Python test methods do not map one-to-one to the MoonBit tests. Results under `results/` and older protocol papers describe previous implementations.

## Gateway behavior

- New homes use AutoGate. Place a reviewed policies.toml in the MoonBit home to set gateway options, risk overrides, principal access and value guards. Existing policy.json homes retain the earlier per-tool policy format. A home containing both files is rejected.
- Native sessions support persistent capabilities through gateway.cas_mode = "persistent". New sessions store signed objects in cas.db with per-session locks and a private master.key. Existing JSON snapshots retain their original backend. Compatibility calls use a separate approval mode and preserve MCP content blocks.
- Approved writes hold an execution lock. After interruption, the next approval inspection or claim marks abandoned executions UNKNOWN. Compare external receipts before taking further action. The local write cache expires with its process.
- GitHub Actions runs the pinned Python verification clients against the MoonBit executable. The checks cover HTTP, stdio, native and compat isolation, interruption, restart, revocation, a ten-second load run and the MCP SDK matrix. The runtime uses MoonBit.

## Remaining compatibility limits

The gateway reads Python version 1 token stores and earlier MoonBit token records. A token update writes the version 1 format. New catalogs use registry.db with the Python sources, tools and revisions tables. Existing bindings.json stays on its original backend. A home containing both catalogs is rejected. The pinned SQLite interop client reads Python capabilities and verifies the reverse direction. SQLite approvals and journal records are shared unless an older approvals.json queue exists. Native reservation timing is still under review. Full label provenance and storage eviction parity remain open. Back up existing homes before testing. HTTP accepts IPv4 and IPv6 loopback addresses. Linux serve --uds PATH uses a private owner-only 0700 directory. Windows transport remains unverified. Codex TOML and Hermes YAML merge generated entries and validate sibling settings before replacement. Changing an existing Hermes mode requires explicit --mode. YAML aliases and duplicate keys are rejected.

The native implementation includes bounded Thompson matching, BM25, trigrams, synonyms, optional semantic scoring and a validated extraction callback. Unicode version differences, schema edge cases and the complete legacy regression and benchmark suites still require comparison. No live model or sustained production load qualification is implied.

## Transport checks

The TCP and Unix transports share JSON-RPC validation, protocol metadata and event-stream response formatting. The HTTP CLI accepts clients without a version header by default for compatibility with existing MoonBit clients. Pass `--require-protocol-version` on TCP to require the header as in the pinned gateway. The native client uses chunked POST requests. The TCP server accepts these when there is no competing Content-Length header. The pinned HTTP handler requires a length. The gateway rejects a live change of CAS mode and suspends tool access after a previously loaded configuration disappears. The interoperability scripts in conformance/ exercise real subprocesses, loopback requests and Python-owned databases.

## Additional reference coverage

The bridge runner imports the four original BridgeCases methods and the dual-endpoint gateway test. It starts the native executable in place of the Python gateway and retains the original upstream servers and assertions. The separate state client exercises failed installs, token updates from concurrent processes, path checks and read-only diagnostics. Gateway extraction requires explicit fields. The standalone broker retains its heuristic extractor, optional callback and separate tiered API. The keyring exposes domain-separated derivation, versioned rotation and record verification. New key material is kept in the local home.
