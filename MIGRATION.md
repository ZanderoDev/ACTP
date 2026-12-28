# Migration coverage

The reference is [ACTP 5e0e02b](https://github.com/ZanderoDev/ACTP/tree/5e0e02b18a87cf407dfc44e5a68cfbe238f279a4). This branch is experimental. Passing the checks below establishes coverage of the listed paths only.

| Area | MoonBit source | Scope |
| --- | --- | --- |
| Parser and planning | ir.mbt, verify.mbt | Assignments, literals, nested calls, bounded preflight, optional strict types and row limits |
| Evaluation | broker.mbt, pipes.mbt, regex.mbt | Eight pipeline operators, filter/count fusion, branching, templates, finite extraction, labels and budgets |
| Capabilities | cas.mbt | Session HMAC, registers, bounded RAM, anonymous file spill on Linux |
| Tools | schema.mbt, guards.mbt, extensions.mbt | JSON Schema subset, local references, value guards, credential redaction, token estimates |
| Side effects | auth.mbt, saga.mbt | Approval claims, cached writes, uncertain outcomes, optional compensation callbacks |
| Gateway | gateway.mbt, transport.mbt, registry.mbt, discovery.mbt | MCP over stdio and loopback HTTP, upstream SSE, catalog revisions and scoped tokens |
| CLI and checks | cli.mbt, i18n.mbt, cmd/actp, cmd/qualify | English and Indonesian CLI preferences, local commands, generic client config export, skill generation, subprocess and HTTP qualification |
| Documentation | site | MoonBit JS target, browser bindings and compiled static bundle |

## Test provenance

- The original 15 plans in `conformance/cases.json` remain unchanged.
- `conformance/differential.json` records 128 deterministic plans evaluated by the original Python broker. The test runs them with default and strict/fused settings.
- `conformance/schemas.json` contains the 40 valid and invalid inputs from eight schema suites in the original MCP bridge tests.
- MoonBit tests also cover register isolation, guard enforcement, signed numbers, regex control characters, write retry, compensation, spill cleanup, token revocation, approval matching, incremental discovery and framed SSE.

## Compatibility limits

Commit [9e8dc1e](https://github.com/ZanderoDev/ACTP/commit/9e8dc1e25f9ad69a32238ac1af9e2b4f92d84dd1) removed 68 legacy files from this branch. The Python package, original tests, benchmark drivers, verification tools, Rust harness and shell runner remain available in the reference revision linked above. The MoonBit implementation runs independently. The original 273 Python test methods do not map one-to-one to the MoonBit tests. Results under `results/` and older protocol papers describe previous implementations.

- The native gateway uses JSON state and per-tool policy. There is no importer for legacy SQLite stores, TOML policy, credentials or persisted capabilities. Pending writes and session caches do not survive process restarts. Reconcile interrupted actions before retrying.
- HTTP serves IPv4 loopback. Unix-domain sockets, automatic client-specific installation and long-lived upstream process reuse are missing. CLI help supports English and Indonesian. Some errors still use machine-readable codes only.
- The new parser, regex, schema validator, extraction heuristics and discovery scoring implement subsets. Advanced regex forms, semantic ranking, model-backed extraction and automatic risk inference are incomplete. Bound tools require explicit policy or approval.
- Local qualification replaces only part of the former benchmark and verification suite. External LLM evaluations, third-party client matrices, formal proofs, sustained production load and Windows behavior are unverified.

Use a separate state directory and retain the reference implementation for workflows that require these features.
