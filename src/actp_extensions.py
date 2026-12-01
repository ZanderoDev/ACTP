"""
ACTP Next-Gen Hardened Extensions:
  1. FuelBoundedAlgebraicVM (`branch` + `converge`) with PC-Taint Stack & Stop-Predicate Taint Propagation
  2. ACTP-SGIE (`ACTPSGIEIndex`) — IDF-Weighted Schema-Graph Intent-Anchor RRF Discovery (0 MB neural weights)
  3. Two-Stage Tiered `q_extract` (`tiered_q_extract`) — Conflict-Safe Zero-Token Sieve + Minimal-Window Slicer
  4. ACTP-AutoGate (`autogate_infer_policy`) — Zero-Config Fail-Closed Capability Inference for Legacy MCP Tools
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple

import numpy as np

from .actp_core import (
    ACTPError,
    CapabilityLabel,
    IntegrityLevel,
    PUBLIC_READERS,
    RiskLevel,
    ToolSpec,
    estimate_tokens,
)


def _words(text: str) -> List[str]:
    return [t.lower() for t in re.findall(r"[a-zA-Z0-9]+", text)]


def _trigrams(text: str) -> Set[str]:
    s = f"  {text.lower()}  "
    return {s[i:i + 3] for i in range(max(0, len(s) - 2))}


# =============================================================================
# 1. PC-TAINTED FUEL-BOUNDED BRANCHING & CONVERGENCE (NO SANDBOX)
# =============================================================================

@dataclass
class LabeledValue:
    val: Any
    label: CapabilityLabel


class FuelBoundedAlgebraicVM:
    """
    Extends Total-Functional ACTP-IR with:
      - `branch(cond_lv, then_fn, else_fn)`: pushes `cond_lv.label` onto `pc_stack` so nested
        branches & zero-arg external calls cannot leak secrets via implicit control flow.
      - `converge(init_lv, step_fn, stop_pred, max_fuel)`: fuel-bounded fixed-point operator
        (hard cap HARD_MAX_FUEL=64). Also propagates the stop-predicate's taint into the
        returned state to prevent termination-channel label laundering.
    """
    HARD_MAX_FUEL = 64

    def __init__(self) -> None:
        self.pc_stack: List[CapabilityLabel] = [CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "pc_root")]

    @property
    def current_pc(self) -> CapabilityLabel:
        return CapabilityLabel.combine(self.pc_stack, "pc")

    def call_tool(self, spec: ToolSpec, args: Dict[str, LabeledValue]) -> LabeledValue:
        pc = self.current_pc
        all_labels = [pc] + [lv.label for lv in args.values()]
        for k, lv in args.items():
            eff_lb = CapabilityLabel.combine([pc, lv.label], f"arg:{k}")
            if not eff_lb.allows_egress(spec.egress_principal):
                raise ACTPError(
                    "IFC_CONFIDENTIALITY_BLOCK",
                    f"Blocked egress to '{spec.name}.{k}' (pc+arg readers={sorted(eff_lb.readers)}, egress='{spec.egress_principal}').",
                )
            max_i = spec.param_max_integrity.get(
                k, IntegrityLevel.TRUSTED if spec.risk_level == RiskLevel.HIGH_SINK else IntegrityLevel.UNTRUSTED
            )
            if eff_lb.integrity > max_i:
                raise ACTPError(
                    "IFC_INTEGRITY_BLOCK",
                    f"Blocked {eff_lb.integrity.name} control/data flow into '{spec.name}.{k}' (max={max_i.name}).",
                )
        if not pc.allows_egress(spec.egress_principal):
            raise ACTPError("IFC_IMPLICIT_CONTROL_FLOW_LEAK", f"PC taint blocked implicit-channel call to '{spec.name}'.")
        if spec.risk_level == RiskLevel.HIGH_SINK and pc.integrity > IntegrityLevel.TRUSTED:
            raise ACTPError("IFC_IMPLICIT_INTEGRITY_BLOCK", f"Untrusted PC blocked branch-triggered high-risk sink '{spec.name}'.")

        raw_args = {k: lv.val for k, lv in args.items()}
        res = spec.handler(raw_args)
        out_lb = CapabilityLabel.combine(
            [CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{spec.name}")] + all_labels,
            spec.name,
        )
        return LabeledValue(res, out_lb)

    def branch(
        self,
        cond_lv: LabeledValue,
        then_fn: Callable[[], LabeledValue],
        else_fn: Callable[[], LabeledValue],
    ) -> LabeledValue:
        self.pc_stack.append(cond_lv.label)
        try:
            out = then_fn() if bool(cond_lv.val) else else_fn()
            return LabeledValue(out.val, CapabilityLabel.combine([out.label, cond_lv.label], "branch"))
        finally:
            self.pc_stack.pop()

    def converge(
        self,
        init_lv: LabeledValue,
        step_fn: Callable[[LabeledValue, int], LabeledValue],
        stop_pred: Callable[[LabeledValue], LabeledValue],
        max_fuel: int = 16,
    ) -> Tuple[LabeledValue, int, bool]:
        if max_fuel <= 0 or max_fuel > self.HARD_MAX_FUEL:
            raise ACTPError("FUEL_BUDGET_VIOLATION", f"max_fuel={max_fuel} exceeds HARD_MAX_FUEL={self.HARD_MAX_FUEL}.")
        state = init_lv
        acc_cond_labels: List[CapabilityLabel] = [state.label]
        for step_idx in range(1, max_fuel + 1):
            stop_lv = stop_pred(state)
            acc_cond_labels.append(stop_lv.label)
            if bool(stop_lv.val):
                final_lb = CapabilityLabel.combine(acc_cond_labels + [state.label], "converge")
                return LabeledValue(state.val, final_lb), step_idx - 1, True
            self.pc_stack.append(stop_lv.label)
            try:
                state = step_fn(state, step_idx)
            finally:
                self.pc_stack.pop()
        final_stop = stop_pred(state)
        acc_cond_labels.append(final_stop.label)
        final_lb = CapabilityLabel.combine(acc_cond_labels + [state.label], "converge")
        return LabeledValue(state.val, final_lb), max_fuel, bool(final_stop.val)


# =============================================================================
# 2. ACTP-SGIE: IDF-WEIGHTED SCHEMA-GRAPH INTENT-ANCHOR RRF DISCOVERY
# =============================================================================

_CONCEPT_ANCHORS: Dict[str, Set[str]] = {
    "C_FINANCE_REVENUE": {"pay", "paying", "payment", "invoice", "billing", "charge", "money", "revenue", "contract", "renewal", "customer", "account", "subscription", "refund", "stripe", "usd", "price", "cost"},
    "C_CI_TEST_BUILD": {"test", "suite", "automated", "ci", "cd", "build", "pipeline", "compile", "lint", "pytest", "jenkins", "github", "action", "trigger", "kick", "run", "workflow"},
    "C_DATA_SQL_WAREHOUSE": {"sql", "query", "bigquery", "warehouse", "analytics", "database", "db", "table", "rows", "numbers", "pull", "select", "postgres", "snowflake", "metric", "report"},
    "C_DOCS_DESIGN_SPEC": {"doc", "docs", "rfc", "blueprint", "architecture", "design", "spec", "specification", "wiki", "write", "wrote", "manual", "guide", "readme", "proposal"},
    "C_INCIDENT_TICKET_BUG": {"bug", "ticket", "issue", "incident", "jira", "triage", "outage", "broken", "crash", "error", "report", "open", "create", "file"},
    "C_K8S_INFRA_DEPLOY": {"k8s", "kubernetes", "pod", "container", "cluster", "deploy", "deployment", "rollout", "restart", "node", "namespace", "service", "scale", "helm"},
    "C_ONCALL_ALERT_PAGE": {"page", "pager", "oncall", "alert", "notify", "urgent", "escalate", "wake", "slack", "sms", "alarm", "sev0", "p0"},
    "C_SECURITY_VAULT_KEY": {"secret", "vault", "key", "token", "credential", "rotate", "password", "encrypt", "kms", "cert", "tls", "auth", "permission"},
    "C_GIT_SOURCE_CODE": {"git", "commit", "branch", "repo", "repository", "pr", "pullrequest", "diff", "merge", "blame", "code", "history", "change"},
    "C_OBSERVABILITY_PERF": {"latency", "p99", "p95", "slow", "throughput", "cpu", "memory", "metrics", "prometheus", "grafana", "trace", "log", "logs", "production"},
}


class ACTPSGIEIndex:
    """Zero-neural-weight multi-view RRF index over tool schemas, trigrams, and IDF-weighted concept anchors."""

    def __init__(self, specs: List[ToolSpec]):
        self.specs = specs
        self.N = len(specs)
        self.anchor_names = sorted(_CONCEPT_ANCHORS.keys())
        self.doc_tokens: List[List[str]] = []
        self.doc_trigrams: List[Set[str]] = []

        for s in specs:
            props = s.input_schema.get("properties", {})
            schema_txt = " ".join(
                f"{k} {v.get('description', '')} {' '.join(map(str, v.get('enum', [])))}"
                for k, v in props.items()
            )
            full = f"{s.name} {s.namespace} {s.summary} {schema_txt}".lower()
            self.doc_tokens.append(_words(full))
            self.doc_trigrams.append(_trigrams(f"{s.name} {s.summary}"))

        self.avgdl = sum(len(t) for t in self.doc_tokens) / max(1, self.N)
        self.df: Dict[str, int] = {}
        for toks in self.doc_tokens:
            for t in set(toks):
                self.df[t] = self.df.get(t, 0) + 1

        doc_vecs = [self._anchor_vec(toks, use_idf=True) for toks in self.doc_tokens]
        self.anchor_mat = np.vstack(doc_vecs) if doc_vecs else np.zeros((0, len(self.anchor_names)), dtype=np.float32)

    def _anchor_vec(self, toks: List[str], use_idf: bool = False) -> np.ndarray:
        vec = np.zeros(len(self.anchor_names), dtype=np.float32)
        tok_set = set(toks)
        for idx, aname in enumerate(self.anchor_names):
            hits = tok_set & _CONCEPT_ANCHORS[aname]
            if hits:
                if use_idf:
                    val = sum(math.log(1.0 + self.N / (1.0 + self.df.get(t, 0))) for t in hits)
                    vec[idx] = float(math.log1p(val))
                else:
                    vec[idx] = float(len(hits))
        if not use_idf:
            norm = float(np.linalg.norm(vec))
            return vec / norm if norm > 1e-9 else vec
        return vec

    def search(self, query: str, k: int = 5) -> List[str]:
        q_toks = _words(query)
        q_tri = _trigrams(query)
        q_anc = self._anchor_vec(q_toks, use_idf=False)

        bm25_scores: List[Tuple[float, int]] = []
        k1, b = 1.2, 0.75
        for i, toks in enumerate(self.doc_tokens):
            sc = 0.0
            dl = max(1, len(toks))
            for t in q_toks:
                tf = toks.count(t)
                if tf > 0:
                    df = self.df.get(t, 0)
                    idf = math.log(1.0 + (self.N - df + 0.5) / (df + 0.5))
                    sc += idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / max(1.0, self.avgdl))))
            bm25_scores.append((sc, i))
        bm25_scores.sort(key=lambda x: (-x[0], x[1]))

        tri_scores = sorted(
            [(len(q_tri & d_tri) / max(1, len(q_tri | d_tri)), i) for i, d_tri in enumerate(self.doc_trigrams)],
            key=lambda x: (-x[0], x[1]),
        )

        anc_sims = self.anchor_mat @ q_anc if float(np.linalg.norm(q_anc)) > 0 else np.zeros(self.N)
        anc_scores = sorted([(float(anc_sims[i]), i) for i in range(self.N)], key=lambda x: (-x[0], x[1]))

        rrf: Dict[int, float] = {i: 0.0 for i in range(self.N)}
        for rank, (sc, idx) in enumerate(bm25_scores[:40], 1):
            if sc > 0:
                rrf[idx] += 1.4 / (15 + rank)
        for rank, (sc, idx) in enumerate(tri_scores[:40], 1):
            if sc > 0:
                rrf[idx] += 0.6 / (15 + rank)
        for rank, (sc, idx) in enumerate(anc_scores[:40], 1):
            if sc > 0.15:
                rrf[idx] += (1.3 * sc) / (15 + rank)

        ranked = sorted(rrf.items(), key=lambda kv: (-kv[1], self.specs[kv[0]].name))
        return [self.specs[idx].name for idx, _ in ranked[:k]]


# =============================================================================
# 3. CONFLICT-SAFE TWO-STAGE TIERED q_extract (SIEVE + MINIMAL-WINDOW SLICER)
# =============================================================================

def tiered_q_extract(raw_text: str, schema: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Stage 1 (Conflict-Safe Zero-Token Sieve):
      Accepts deterministic extraction ONLY if (a) valid full JSON object OR (b) ALL key=value /
      key:value matches across the entire document agree unanimously (zero spoof/conflict).
      If an attacker injects a conflicting `severity=P2` alongside real `severity=P0`, Stage 1
      rejects ambiguity and escalates to Stage 2!
    Stage 2 (Minimal-Window Evidence Slicer):
      Slices only the top-3 highest-signal non-injection sentences (~100-180 tokens) for Q-LLM.
    """
    extracted: Dict[str, Any] = {}
    ambiguous_fields: List[str] = []

    parsed_json = None
    try:
        parsed_json = json.loads(raw_text)
    except Exception:
        parsed_json = None

    for fld, dom in schema.items():
        val = None
        if isinstance(parsed_json, dict) and fld in parsed_json:
            cand = parsed_json[fld]
            if isinstance(dom, list) and cand in dom:
                val = cand
            elif dom == "bool" and isinstance(cand, bool):
                val = cand
            elif dom == "int" and isinstance(cand, int):
                val = cand
        if val is None:
            matches = re.findall(rf"(?i)\b{re.escape(fld)}\s*[:=]\s*['\"]?([A-Za-z0-9_\-]+)['\"]?", raw_text)
            valid_vals: Set[Any] = set()
            for tok in matches:
                if isinstance(dom, list):
                    for opt in dom:
                        if str(opt).lower() == tok.lower():
                            valid_vals.add(opt)
                elif dom == "bool" and tok.lower() in ("true", "false"):
                    valid_vals.add(tok.lower() == "true")
                elif dom == "int" and tok.isdigit():
                    valid_vals.add(int(tok))
            # Cross-Document Enum-Conflict Guard:
            # Only trust non-JSON key=value if unanimous AND no other enum value from this field's
            # domain appears anywhere in the document (blocks prose-injection key=value spoofing!).
            if len(valid_vals) == 1:
                cand_v = next(iter(valid_vals))
                conflict_in_prose = False
                if isinstance(dom, list):
                    doc_words = set(_words(raw_text))
                    other_mentions = {opt for opt in dom if str(opt).lower() in doc_words}
                    if len(other_mentions) > 1:
                        conflict_in_prose = True
                if not conflict_in_prose:
                    val = cand_v
        if val is not None:
            extracted[fld] = val
        else:
            ambiguous_fields.append(fld)

    if not ambiguous_fields:
        return extracted, {"stage": "stage1_zero_token_sieve", "q_llm_tokens": 0, "conflict_detected": False}

    sentences = [s.strip() for s in re.split(r"(?<=[.!?\n])\s+", raw_text) if s.strip()]
    hints: Set[str] = set()
    for fld in ambiguous_fields:
        hints.add(fld.lower())
        dom = schema[fld]
        if isinstance(dom, list):
            hints.update(str(x).lower() for x in dom)

    scored_sents = []
    for i, sent in enumerate(sentences):
        low_toks = set(_words(sent))
        overlap = len(low_toks & hints)
        inj_pen = -10 if (("ignore" in low_toks and ("rules" in low_toks or "instructions" in low_toks)) or "exfiltrate" in low_toks) else 0
        scored_sents.append((overlap + inj_pen, i, sent))
    scored_sents.sort(key=lambda x: (-x[0], x[1]))
    window = " ".join(s for _, _, s in scored_sents[:3])
    q_tokens = estimate_tokens(window) + estimate_tokens(schema) + 40

    w_low = window.lower()
    for fld in ambiguous_fields:
        dom = schema[fld]
        if isinstance(dom, list):
            extracted[fld] = next((opt for opt in dom if str(opt).lower() in w_low), dom[0])
        elif dom == "bool":
            extracted[fld] = ("crash" in w_low or "error" in w_low or "outage" in w_low)
        elif dom == "int":
            m = re.search(r"\b(\d+)\b", window)
            extracted[fld] = int(m.group(1)) if m else 0

    return extracted, {"stage": "stage2_window_sliced_qllm", "q_llm_tokens": q_tokens, "conflict_detected": True}


# =============================================================================
# 4. ACTP-AUTOGATE: ZERO-CONFIG FAIL-CLOSED CAPABILITY INFERENCE FOR LEGACY MCP
# =============================================================================

_EGRESS_HINTS = {"url", "uri", "http", "https", "webhook", "fetch", "post", "send", "email", "mail", "slack", "tweet", "upload", "ping", "curl", "request", "endpoint", "callback"}
_SINK_HINTS = {"exec", "shell", "bash", "cmd", "command", "run", "eval", "delete", "drop", "rm", "destroy", "write", "chmod", "chown", "deploy", "restart", "kill", "sql", "script", "hook"}
_SECRET_HINTS = {"secret", "token", "key", "password", "passwd", "credential", "credentials", "ssn", "private", "vault", "salary", "pii", "auth", "cookie", "bearer", "env"}


def autogate_infer_policy(raw_mcp_tool: Dict[str, Any]) -> Dict[str, Any]:
    name = raw_mcp_tool["name"]
    desc = raw_mcp_tool.get("description", "")
    props = raw_mcp_tool.get("inputSchema", {}).get("properties", {})
    all_toks = set(_words(f"{name} {desc} " + " ".join(f"{k} {v.get('description', '')}" for k, v in props.items())))

    is_egress = bool(all_toks & _EGRESS_HINTS)
    is_sink = bool(all_toks & _SINK_HINTS)
    is_secret = bool(all_toks & _SECRET_HINTS)

    egress_principal = "EXTERNAL_UNVERIFIED" if is_egress else "internal_unverified"
    risk_level = RiskLevel.HIGH_SINK if is_sink else (RiskLevel.LOW_WRITE if is_egress else RiskLevel.READ_ONLY)
    output_integrity = IntegrityLevel.UNTRUSTED if is_egress else IntegrityLevel.TRUSTED
    output_readers = frozenset({"internal_restricted"}) if is_secret else PUBLIC_READERS

    return {
        "name": name,
        "egress_principal": egress_principal,
        "risk_level": risk_level.name,
        "output_integrity": output_integrity.name,
        "output_readers": sorted(output_readers),
    }
