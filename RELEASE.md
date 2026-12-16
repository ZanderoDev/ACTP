## ACTP 1.2.2

Install with `python -m pip install --upgrade actp==1.2.2` on Python 3.10 or later. Use `actp[hermes]==1.2.2` to merge existing Hermes YAML.

### Changes

- Native and compatibility calls enforce supported schemas and scoped value guards. Unknown policy keys stop dispatch. Low-impact writes require trusted or endorsed data by default.
- Approval reservations and recovery distinguish uncertain outcomes from confirmed failures. Session and policy boundaries also apply to discovery and capability access.
- The gateway handles bursts of TCP connections with a larger listen queue. The broker uses bounded regex matching and explicit register exhaustion reporting.
- Added installed-wheel crash recovery tests, independent MCP SDK checks over HTTP and stdio, and a reproducible load test.

### Upgrade

Stop older gateway processes and back up the protected state directory. Reconcile in-flight or unknown writes with upstream receipts before retrying. Run `actp sync` after upgrading, then `actp doctor`. Review rejected legacy approvals and recreate handles bound to older policies. The compatibility endpoint enforces per-call policy only.

[Qualification and limitations](https://github.com/ZanderoDev/ACTP/blob/1.2.2/STABILITY.md) · [Measured results](https://github.com/ZanderoDev/ACTP/blob/1.2.2/results/qualification.json) · [Draft XML for review](https://github.com/ZanderoDev/ACTP/blob/1.2.2/docs/ietf/draft-mufid-actp-04.xml)

The Linux loopback test completed 72,000 requests in one hour with zero errors. On six matched documents, tiered extraction used 765 tokens versus 11,650 with full documents. Both scored 6/6. API time increased from 36.585 to 38.893 seconds. These measurements cover fixed workloads only.
