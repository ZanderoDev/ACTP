> Historical reference for the Python implementation. For the MoonBit branch, see [migration coverage](https://github.com/ZanderoDev/ACTP/blob/actp-MoonBit/MIGRATION.md).

# MCP gateway interoperability (1.2.4)

The gateway can bind remote Streamable HTTP and stdio tools, exposing them either as native ACTP plans (`/mcp`) or conventional MCP calls (`/mcp/compat`). This patch addresses the former `Unsupported schema constraint anyOf` failure, and preserves ordinary MCP result blocks in compat mode rather than double-encoding their envelope as text.

## Local usage

```sh
python -m pip install --force-reinstall .
actp doctor --init
actp bind 'https://mcp.parallel.ai/mcp' --name parallel
actp list
actp install claude --mode compat --apply
actp serve --port 1400
```

Use `/mcp/compat` for an ordinary MCP client; use `/mcp` for ACTP-aware clients. The upstream tool name is namespaced (`parallel.web_search` if the upstream advertises `web_search`). `actp install` provisions a dedicated local Bearer token. To use native mode, install with `--mode native` instead.

AutoGate conservatively treats open-world/egress tools as HIGH_SINK, including search tools with `openWorldHint: true`. Review the tool, approve the individual request using `actp approvals list` and `actp approve <id>`, and retry identical arguments in compat mode; in native mode pass `approval_id` explicitly. This patch does not bypass AutoGate, IFC, guards, or approval checks. For a reviewed tool, an operator may explicitly configure a risk override in `policies.toml`; no override is applied by the patch.

## Supported validation subset

- JSON Schema 2020-12 by default; declared draft-07 and 2019-09 are also supported within the subset. MCP input must be an object.
- Existing type, enum, const, required, numeric and length limits, properties, items and schema/boolean `additionalProperties` remain enforced.
- `anyOf`, `oneOf`, `allOf`, `not`, `if`/`then`/`else`, local JSON Pointer `$ref`, `$defs` and `definitions`, boolean subschemas.
- `patternProperties`, `propertyNames`, `dependentRequired`, `dependentSchemas`, legacy `dependencies`, `minProperties`, `maxProperties`.
- `prefixItems`, `contains`/`minContains`/`maxContains`, `uniqueItems`, `multipleOf`, and legacy tuple `items`/`additionalItems` when the declared draft allows them.
- No remote schema retrieval; no changes to HTTP SSRF policy or redirects. Unresolved references, unsupported assertions (including `unevaluatedProperties`, `unevaluatedItems`, dynamic references/anchors and nested resource identifiers), unknown explicit dialects and unsafe regexes fail closed. `format` is an annotation, not an assertion. Integers retain ACTP's strict Python integer representation (booleans and integral floats are not integers). Pattern support is the ACTP bounded linear regex dialect, not the complete ECMAScript dialect. Local recursive references are limited by the validation work and depth budgets, and URI-percent-encoded pointer fragments are not supported.
- Schema nesting is capped at 32, schema nodes at 4,096, validation depth at 128, and validation work at 100,000 units (including array/object traversal and regex work). Native full discovery is a structural projection of untrusted metadata, not the authoritative schema; actual validation uses the pinned schema. Compat lists the pinned input schema directly.
- Existing MCP support is tool-oriented, not a transparent implementation of all MCP features. OAuth negotiation, arbitrary upstream authentication headers, legacy standalone SSE transport, resources/prompts proxying, modern input-required workflows, `x-mcp-header` mirroring and output-schema propagation are not implemented by this patch. JSON/SSE *responses* over Streamable HTTP are supported.

## Verification

Run `python -m pytest -q tests/test_mcp_schema_bridge.py` and the full `python -m pytest -q` suite. The new tests use two real loopback HTTP servers (client-facing ACTP and a fixture upstream), synthetic Parallel-shaped schemas, paginated modern discovery, legacy initialize/session/SSE, compat and native execution, approval gating, original MCP text/image/structured results and tool errors. Invalid arguments must not reach upstream. Optional differential tests use `jsonschema` if installed; it is not a runtime dependency.

The public Parallel endpoint was not live-verified in this sandbox: outbound DNS resolution failed. The fixture is constructed from common MCP schema patterns and the documented search argument names; it is not a captured production tool definition. The user subsequently reported successful discovery of six Parallel tools and a live compatibility-mode web search with isError=false and structuredContent. Other Parallel tools and live native mode remain unverified.
