> Historical reference for the Python implementation. For the MoonBit branch, see [migration coverage](https://github.com/ZanderoDev/ACTP/blob/actp-MoonBit/MIGRATION.md).

## ACTP 1.2.4

Install after publication with `python -m pip install --upgrade actp==1.2.4` (Python 3.10+).

### Changes

- Expand bounded JSON Schema validation for MCP tool discovery and invocation, including composition and local references.
- Improve MCP compatibility response forwarding, including structured content and upstream error status.
- Add schema regression and local gateway integration tests. The previous bilingual CLI remains available.
- Publish stable distributions through tag-triggered GitHub Actions only after verification.

### Verification and limitations

The local patch passed 264 tests. The user reported live Parallel discovery of six tools and successful compatibility-mode web search. Other live Parallel tools and native live execution are not yet verified. See [MCP compatibility](docs/MCP_COMPATIBILITY.md) for supported features and limits. IETF draft 04 is unchanged.
