# ACTP v0.1.0a9 -> v0.1.0a10 Autonomous 5-Tier Deep Audit Log

- **Target Repository:** `ZanderoDev/ACTP` (baseline commit `140a8ea`, `v0.1.0a9`)
- **Start Timestamp (UTC):** `2026-12-10T04:22:58Z` (`1796876578.79`)
- **End Timestamp (UTC):** `2026-12-10T04:33:53Z` (`1796877233.70`)
- **Actual Elapsed Time:** `654.9` seconds (~`10.9` minutes; all 5 Tiers completed without artificial sleep padding)
- **Final Verification:** `16/16` Core Tests PASSED, `104/104` Adversarial Security Probes BLOCKED (`100.0%`), `0` warnings under `-W error::SyntaxWarning`, clean wheel build verified with `numpy` blocked.

## Iteration Log (Tier 1 -> Tier 5)

| Iter | Tier | Bug ID | Module / Symbol | Root Cause | Fix & Verification |
|---|---|---|---|---|---|
| 1 | Tier 1 | AUDIT-BUG-01 | `src/actp_core.py` (`IndexedView.sort_by`, `ACTPBroker.run` `sort`) | Mixed-type values (`int`, `str`, `None`, `bool`) caused uncaught `TypeError: '<' not supported`. | Added deterministic total-order `_total_sort_key(v)` across all JSON types. Verified by **S99**. |
| 2 | Tier 1 | AUDIT-BUG-02 | `src/actp_core.py` (`sort`, `group_count`, `join`, `slice`, `count`) | Non-collection inputs (e.g., `int`) raised raw Python `TypeError` instead of structured `ACTPError`. | Added explicit input type guards raising `ACTPError("PIPE_ERROR", ...)`. Verified by **S99**. |
| 3 | Tier 2 | AUDIT-BUG-03 | `src/actp_core.py` (`_eval_predicate` `Eq`/`NotEq`) | Python bool-int coercion (`True == 1`, `False == 0`) leaked boolean rows into integer equality filters. | Enforced `(type(lhs) is bool) == (type(rhs) is bool)` on `Eq` and `NotEq`. Verified by **S100**. |
| 4 | Tier 2 | AUDIT-BUG-04 | `src/actp_core.py` (`CASHeap._serialize`) | Default `json.dumps(..., allow_nan=True)` emitted non-RFC-8259 `NaN`/`Infinity` tokens. | Set `allow_nan=False` and raised `ACTPError("SERIALIZATION_ERROR", ...)`. Verified by **S101**. |
| 5 | Tier 3 | AUDIT-BUG-05 | `src/actp_core.py` (`MCPStatelessHTTPAdapter.__init__`) | Accepted arbitrary URL schemes (e.g., `file:///etc/hosts`), allowing local file reads via `urlopen`. | Validated `urllib.parse.urlparse(endpoint_url).scheme in ("http", "https")` and non-empty `netloc`. Verified by **S102**. |
| 6 | Tier 3 | AUDIT-BUG-06 | `src/actp_core.py` (`_preflight_verify`) | Session `control_plane_taint` was only checked at runtime, letting prior `LOW_WRITE` tools execute before `HIGH_SINK` failed. | Added `control_plane_taint` check in `_preflight_verify` (`side_effects == 0`) + safe `taint_audit` fallback. Verified by **S103**. |
| 7 | Tier 2 | AUDIT-BUG-07 | `src/actp_core.py` (`slice`, `lines`) | `int(True)` / `int(False)` silently accepted boolean bounds as `1` / `0`. | Rejected `isinstance(v, bool)` with `ACTPError("PIPE_ERROR", ...)`. Verified by **S100**. |
| 8 | Tier 3 | AUDIT-BUG-08 | `src/actp_core.py` (`CASHeap.read_value`) | Read `entry.in_ram`, `entry.data`, or `entry.spill_path` after releasing `self._lock` (TOCTOU race with concurrent spill/eviction). | Snapshotted `raw`, `expected_cid`, and `label_canon` atomically inside `with self._lock:`. Verified by **S104**. |
| 9 | Tier 3 | AUDIT-BUG-09 | `src/actp_core.py` (`ACTPBroker.run` `_idempotency_journal`) | Mutated shared `OrderedDict` under per-key `idem_lock` instead of `self._idem_guard_lock`, risking concurrent corruption on distinct keys. | Guarded all `_idempotency_journal` lookups, `move_to_end`, writes, and evictions under `self._idem_guard_lock` (released before handler execution). Verified by **S104**. |
| 10 | Tier 5 | AUDIT-BUG-10 | `src/actp_extensions.py` (`ACTPSGIEIndex`), `src/cli.py`, `src/baselines.py` | `ACTPSGIEIndex.search()` scanned `toks.count(t)` ($O(\text{dl})$ per query term); unused imports in `cli.py` and `baselines.py`. | Precomputed `self.doc_tf: List[Dict[str, int]]` for $O(1)$ term-frequency lookup; removed unused imports. |
| 11 | Tier 4 | Regression Suite | `benchmarks/bench_security_redteam.py` | Added 6 regression probes **S99–S104** under `Autonomous_Deep_Audit_Probes`. | Full suite passes `16/16` core + `104/104` security probes (`100.0%`). |
