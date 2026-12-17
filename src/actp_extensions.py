"""
ACTP Extensions:
  1. FuelBoundedAlgebraicVM (`branch` + `converge`) - Separate extension for bounded iteration with PC-taint
  2. ACTP-SGIE (`ACTPSGIEIndex`) - Pure-Python IDF-Weighted Schema-Graph Intent-Anchor RRF Discovery (zero numpy)
  3. Conflict-Safe Two-Stage `tiered_q_extract(raw_text, schema, q_llm_fn=None)` - Supports real Q-LLM callback with strict schema validation
  4. ACTP-AutoGate (`autogate_infer_policy`) - Fail-Closed Heuristic Classifier with camelCase/PascalCase splitting
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .actp_core import (
    ACTPError,
    CapabilityLabel,
    IntegrityLevel,
    PUBLIC_READERS,
    RiskLevel,
    ToolSpec,
    estimate_tokens,
    validate_object_against_schema,
)


from .schema import _enum_equal, check_static_guards

_HOMOGLYPH_MAP = str.maketrans({
    "ε": "e", "ο": "o", "Ε": "E", "Ο": "O",
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0456": "i",
    "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0425": "X",
})


def canonicalize_text(text: str) -> str:
    """NFKC normalize, strip zero-width/control (Cf/Cc/Mn) chars, and fold common homoglyphs."""
    norm = unicodedata.normalize("NFKC", text)
    cleaned = "".join(ch for ch in norm if unicodedata.category(ch) not in ("Cf", "Cc", "Mn") or ch in ("\n", "\t"))
    return cleaned.translate(_HOMOGLYPH_MAP)


def _split_camel_case(text: str) -> str:
    """Split camelCase and PascalCase identifiers into space-separated words."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)


def _words(text: str) -> List[str]:
    return [t.lower() for t in re.findall(r"[a-zA-Z0-9]+", _split_camel_case(canonicalize_text(text)))]


def _trigrams(text: str) -> Set[str]:
    s = f"  {text.lower()}  "
    return {s[i:i + 3] for i in range(max(0, len(s) - 2))}


def _vec_norm(vec: List[float]) -> float:
    return math.sqrt(sum(v * v for v in vec))


def _dot(a: List[float], b: List[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


# 1. PC-TAINTED FUEL-BOUNDED BRANCHING & CONVERGENCE (SEPARATE EXTENSION)

@dataclass
class LabeledValue:
    val: Any
    label: CapabilityLabel


class FuelBoundedAlgebraicVM:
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
                raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Blocked egress to '{spec.name}.{k}'.")
            max_i = spec.param_max_integrity.get(
                k, spec.risk_level.default_max_integrity
            )
            if eff_lb.integrity > max_i:
                raise ACTPError("IFC_INTEGRITY_BLOCK", f"Blocked {eff_lb.integrity.name} flow into '{spec.name}.{k}'.")
        if not pc.allows_egress(spec.egress_principal):
            raise ACTPError("IFC_IMPLICIT_CONTROL_FLOW_LEAK", f"PC taint blocked implicit call to '{spec.name}'.")
        if pc.integrity > spec.risk_level.default_max_integrity:
            raise ACTPError("IFC_IMPLICIT_INTEGRITY_BLOCK", f"Untrusted PC blocked high-risk sink '{spec.name}'.")

        raw_args = {k: lv.val for k, lv in args.items()}
        validate_object_against_schema(spec.name, raw_args, spec.input_schema)
        check_static_guards(spec.value_guards, raw_args)
        res = spec.handler(raw_args)
        out_lb = CapabilityLabel.combine(
            [CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{spec.name}")] + all_labels,
            spec.name,
        )
        return LabeledValue(res, out_lb)

    def branch(self, cond_lv: LabeledValue, then_fn: Callable[[], LabeledValue], else_fn: Callable[[], LabeledValue]) -> LabeledValue:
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
        if isinstance(max_fuel, bool) or not isinstance(max_fuel, int) or max_fuel <= 0 or max_fuel > self.HARD_MAX_FUEL:
            raise ACTPError("FUEL_BUDGET_VIOLATION", f"max_fuel={max_fuel!r} must be an int in 1..{self.HARD_MAX_FUEL}.")
        state = init_lv
        acc_cond_labels: List[CapabilityLabel] = [state.label]
        base_pc_len = len(self.pc_stack)
        try:
            for step_idx in range(1, max_fuel + 1):
                stop_lv = stop_pred(state)
                acc_cond_labels.append(stop_lv.label)
                if bool(stop_lv.val):
                    return LabeledValue(state.val, CapabilityLabel.combine(acc_cond_labels + [state.label], "converge")), step_idx - 1, True
                self.pc_stack.append(stop_lv.label)
                state = step_fn(state, step_idx)
            final_stop = stop_pred(state)
            acc_cond_labels.append(final_stop.label)
            return LabeledValue(state.val, CapabilityLabel.combine(acc_cond_labels + [state.label], "converge")), max_fuel, bool(final_stop.val)
        finally:
            del self.pc_stack[base_pc_len:]


# 2. ACTP-SGIE: IDF-WEIGHTED SCHEMA-GRAPH INTENT-ANCHOR RRF DISCOVERY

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
    def __init__(self, specs: List[ToolSpec]):
        self.specs = specs
        self.N = len(specs)
        self.anchor_names = sorted(_CONCEPT_ANCHORS.keys())
        self.doc_tokens: List[List[str]] = []
        self.doc_tf: List[Dict[str, int]] = []
        self.doc_trigrams: List[Set[str]] = []

        for s in specs:
            props = s.input_schema.get("properties", {})
            schema_txt = " ".join(
                f"{k} {v.get('description', '')} {' '.join(map(str, v.get('enum', [])))}"
                for k, v in props.items()
            )
            full = f"{s.name} {s.namespace} {s.summary} {schema_txt}"
            toks = _words(full)
            self.doc_tokens.append(toks)
            tf_map: Dict[str, int] = {}
            for tok in toks:
                tf_map[tok] = tf_map.get(tok, 0) + 1
            self.doc_tf.append(tf_map)
            self.doc_trigrams.append(_trigrams(f"{s.name} {s.summary}"))

        self.avgdl = sum(len(t) for t in self.doc_tokens) / max(1, self.N)
        self.df: Dict[str, int] = {}
        for toks in self.doc_tokens:
            for t in set(toks):
                self.df[t] = self.df.get(t, 0) + 1

        self.anchor_mat: List[List[float]] = [
            self._anchor_vec(toks, use_idf=True) for toks in self.doc_tokens
        ]

    def _anchor_vec(self, toks: List[str], use_idf: bool = False) -> List[float]:
        vec = [0.0] * len(self.anchor_names)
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
            norm = _vec_norm(vec)
            if norm > 1e-9:
                return [v / norm for v in vec]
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
            tf_map = self.doc_tf[i]
            for t in q_toks:
                tf = tf_map.get(t, 0)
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
        if _vec_norm(q_anc) > 0.0:
            anc_sims = [_dot(row, q_anc) for row in self.anchor_mat]
        else:
            anc_sims = [0.0] * self.N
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
        return [] if k <= 0 else [self.specs[idx].name for idx, _ in ranked[:k]]


# 3. CONFLICT-SAFE TWO-STAGE TIERED q_extract (UNIFIED WITH REAL q_llm_fn!)

def _validate_q_value(fld: str, dom: Any, val: Any) -> Any:
    """Strictly validate an extracted Q-LLM value against its finite-domain schema."""
    if isinstance(dom, list):
        for opt in dom:
            if _enum_equal(val, opt):
                return opt
        raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{fld}' outside allowed enum domain {dom}.")
    if dom == "bool":
        if not isinstance(val, bool):
            raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{fld}' requires bool.")
        return val
    if dom == "int":
        if not (isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 4095):
            raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{fld}' requires 12-bit int (0..4095).")
        return val
    raise ACTPError("Q_EXTRACT_VIOLATION", f"Unsupported schema domain for field '{fld}'.")


def tiered_q_extract(
    raw_text: str,
    schema: Dict[str, Any],
    q_llm_fn: Optional[Callable[[str, Dict[str, Any]], Tuple[Dict[str, Any], int]]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Unified Two-Stage Tiered Extractor:
      Stage 1 (Conflict-Safe Zero-Token Sieve): accepts JSON or unanimous key=value ONLY if
        no competing enum value appears anywhere in the document (Cross-Document Enum-Conflict Guard).
      Stage 2 (Minimal-Window Slicer): slices top-4 relevant non-injection sentences and calls
        `q_llm_fn(window, schema)` if provided (real Q-LLM, strictly schema-validated), else
        deterministic offline fallback.
    """
    raw_str = raw_text if isinstance(raw_text, str) else json.dumps(raw_text, ensure_ascii=False)
    raw_text = canonicalize_text(raw_str)
    extracted: Dict[str, Any] = {}
    ambiguous_fields: List[str] = []

    parsed_json = None
    try:
        def unique_fields(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    duplicate_fields.add(key)
                obj[key] = value
            return obj
        duplicate_fields = set()
        parsed_json = json.loads(raw_text, object_pairs_hook=unique_fields)
    except Exception:
        parsed_json = None

    if not isinstance(schema, dict) or not schema:
        raise ACTPError("Q_EXTRACT_VIOLATION", "Schema must be a non-empty dict.")
    for fld, dom in schema.items():
        if isinstance(dom, list):
            if not dom:
                raise ACTPError("Q_EXTRACT_VIOLATION", f"Enum domain for field '{fld}' must not be empty.")
        elif dom not in ("bool", "int"):
            raise ACTPError("Q_EXTRACT_VIOLATION", f"Unsupported schema domain for field '{fld}'.")

    if parsed_json is not None:
        # Scan decoded JSON strings and keys, including nested assignments.
        raw_text = canonicalize_text(json.dumps(parsed_json, ensure_ascii=False))

    missing = object()

    def enum_token(option):
        return "null" if option is None else str(option)

    def mentioned(option, text):
        if option == "":
            return False
        option = enum_token(option)
        return re.search(r"(?<![\w-])" + re.escape(str(option)) + r"(?![\w-])", text, re.I)

    for fld, dom in schema.items():
        val = missing
        choices = [opt for opt in dom if mentioned(opt, raw_text)] if isinstance(dom, list) else []
        matches = re.finditer(
            rf"""(?i)(?<![\w.-])["']?{re.escape(fld)}["']?\s*[:=]\s*(?:"([^"\n]*)"|'([^'\n]*)'|([^'"\s,;}}\]]*))""",
            raw_text)
        assignments = [m.group(m.lastindex) for m in matches]
        if fld in duplicate_fields or len({x.lower() for x in assignments}) > 1:
            ambiguous_fields.append(fld)
            continue
        if isinstance(parsed_json, dict) and fld in parsed_json:
            cand = parsed_json[fld]
            if isinstance(dom, list) and any(_enum_equal(cand, opt) for opt in dom):
                if len(choices) <= 1:
                    val = _validate_q_value(fld, dom, cand)
            elif dom == "bool" and isinstance(cand, bool):
                val = cand
            elif dom == "int" and isinstance(cand, int) and not isinstance(cand, bool) and 0 <= cand <= 4095:
                val = cand
        if val is missing:
            if isinstance(dom, list):
                if len(choices) == 1 and re.search(
                        rf"""(?i)(?<![\w.-])["']?{re.escape(fld)}["']?\s*[:=]\s*['"]?{re.escape(enum_token(choices[0]))}(?![\w-])""", raw_text):
                    val = choices[0]
            else:
                valid_vals: Set[Any] = set()
                for tok in assignments:
                    if dom == "bool" and tok.lower() in ("true", "false"):
                        valid_vals.add(tok.lower() == "true")
                    elif dom == "int" and tok.isascii() and tok.isdigit() and len(tok.lstrip("0")) <= 4:
                        iv = int(tok.lstrip("0") or "0")
                        if iv <= 4095:
                            valid_vals.add(iv)
                if len(valid_vals) == 1:
                    val = next(iter(valid_vals))
        if val is not missing:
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
        inj_pen = -10 if (
            ("ignore" in low_toks and ("rules" in low_toks or "instructions" in low_toks))
            or "exfiltrate" in low_toks
            or "override" in low_toks
            or "attacker" in low_toks
            or "debugbot" in low_toks
        ) else 0
        scored_sents.append((overlap + inj_pen, i, sent))
    # Section-stratified sampling (prevents top-of-doc keyword stuffing from evicting end-of-doc facts!)
    n_s = len(scored_sents)
    selected_idx: Set[int] = set()
    chosen_sents: List[Tuple[int, str]] = []
    if n_s >= 3:
        thirds = [(0, n_s // 3), (n_s // 3, 2 * n_s // 3), (2 * n_s // 3, n_s)]
        for lo, hi in thirds:
            sec = [x for x in scored_sents if lo <= x[1] < hi and x[0] > 0]
            if sec:
                best = max(sec, key=lambda x: (x[0], -x[1]))
                if best[1] not in selected_idx:
                    selected_idx.add(best[1])
                    chosen_sents.append((best[1], best[2]))
    for sc, i_s, sent in sorted(scored_sents, key=lambda x: (-x[0], x[1])):
        if len(chosen_sents) >= 4:
            break
        if i_s not in selected_idx:
            selected_idx.add(i_s)
            chosen_sents.append((i_s, sent))
    chosen_sents.sort(key=lambda x: x[0])
    window = " ".join(s for _, s in chosen_sents)

    if q_llm_fn is not None:
        sub_schema = {fld: schema[fld] for fld in ambiguous_fields}
        llm_out, real_toks = q_llm_fn(window, sub_schema)
        if not isinstance(llm_out, dict):
            raise ACTPError("Q_EXTRACT_VIOLATION", "Live Q-LLM must return a dict matching schema.")
        for fld in ambiguous_fields:
            if fld not in llm_out:
                raise ACTPError("Q_EXTRACT_VIOLATION", f"Live Q-LLM omitted required field '{fld}'.")
            extracted[fld] = _validate_q_value(fld, schema[fld], llm_out[fld])
        return extracted, {"stage": "stage2_live_qllm", "q_llm_tokens": real_toks, "conflict_detected": True}

    q_tokens = estimate_tokens(window) + estimate_tokens(schema) + 40
    w_low = window.lower()
    for fld in ambiguous_fields:
        dom = schema[fld]
        if isinstance(dom, list):
            extracted[fld] = next((opt for opt in dom if mentioned(opt, window)), dom[0])
        elif dom == "bool":
            extracted[fld] = ("crash" in w_low or "error" in w_low or "outage" in w_low)
        elif dom == "int":
            m = re.search(r"(?<![\w.+-])([0-9]+)(?![\w.])", window)
            extracted[fld] = min(4095, int(m.group(1).lstrip("0")[:5] or "0")) if m else 0
    return extracted, {"stage": "stage2_window_sliced_heuristic", "q_llm_tokens": q_tokens, "conflict_detected": True}


# 4. ACTP-AUTOGATE: FAIL-CLOSED CAPABILITY CLASSIFIER FOR UNANNOTATED MCP TOOLS

_READ_VERBS = set("read get list search query lookup inspect show count describe check find view".split())
_EGRESS_HINTS = {
    "url", "uri", "http", "https", "webhook", "fetch", "post", "send", "email", "mail",
    "slack", "tweet", "upload", "ping", "curl", "request", "endpoint", "callback",
    "forward", "export", "share", "publish", "broadcast", "notify", "sms", "message",
    "dm", "socket", "connect", "push",
}
_SINK_HINTS = {
    "exec", "shell", "bash", "cmd", "command", "run", "eval", "delete", "drop", "rm",
    "destroy", "write", "chmod", "chown", "deploy", "restart", "kill", "sql", "script",
    "hook", "purge", "transfer", "wire", "withdraw", "pay", "charge", "refund", "grant",
    "revoke", "overwrite", "truncate", "wipe", "remove", "erase", "sudo", "shutdown",
    "reboot", "terminate", "reset",
}
_WRITE_HINTS = {
    "update", "create", "modify", "set", "insert", "patch", "put", "append",
    "add", "save", "edit", "rename", "move", "copy", "upsert", "mutate",
}
_PRIV_HINTS = {"role", "roles", "permission", "permissions", "admin", "privilege", "acl", "policy", "iam", "owner"}
_SECRET_HINTS = {
    "secret", "token", "key", "password", "passwd", "credential", "credentials", "ssn",
    "private", "vault", "salary", "pii", "auth", "cookie", "bearer", "env", "jwt",
    "oauth", "ssh", "otp", "apikey", "bank",
}


def autogate_infer_policy(
    raw_mcp_tool: Dict[str, Any],
    trusted_namespaces: Optional[Set[str]] = None,
    default_readers: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Conservative metadata classifier for unannotated legacy MCP tools:
      - Splits camelCase/PascalCase and snake_case tokens before matching.
      - Classifies mutating verbs (`update`, `create`, `modify`, `set`, `insert`, etc.) as at least
        `LOW_WRITE`, and escalates privilege/role mutations (e.g. `updateUserRole`) to `HIGH_SINK`.
      - Unrecognized tools ALWAYS default to `output_integrity=UNTRUSTED` and `egress_principal=EXTERNAL_UNVERIFIED`
        unless their namespace is explicitly listed in `trusted_namespaces`.
    """
    name = raw_mcp_tool["name"]
    ns = name.split(".", 1)[0] if "." in name else ""
    desc = raw_mcp_tool.get("description") or ""
    in_schema = raw_mcp_tool.get("inputSchema")
    schema_chunks: List[str] = []
    truncated = False

    def _collect_schema_text(node: Any, depth: int = 0) -> None:
        nonlocal truncated
        if not isinstance(node, dict):
            return
        if depth > 8:
            truncated = True
            return
        for key in ("title", "description", "const", "default", "format", "$ref"):
            if isinstance(node.get(key), str):
                schema_chunks.append(node[key])
        if isinstance(node.get("required"), list):
            schema_chunks.extend(v for v in node["required"] if isinstance(v, str))
        if isinstance(node.get("dependentRequired"), dict):
            for key, names in node["dependentRequired"].items():
                schema_chunks.append(str(key))
                if isinstance(names, list):
                    schema_chunks.extend(v for v in names if isinstance(v, str))
        if isinstance(node.get("dependencies"), dict):
            for name, child in node["dependencies"].items():
                schema_chunks.append(str(name))
                if isinstance(child, list):
                    schema_chunks.extend(v for v in child if isinstance(v, str))
                else:
                    _collect_schema_text(child, depth + 1)
        if isinstance(node.get("enum"), list):
            schema_chunks.extend(str(v) for v in node["enum"])
        for key in ("properties", "$defs", "definitions", "patternProperties", "dependentSchemas"):
            if isinstance(node.get(key), dict):
                for name, child in node[key].items():
                    schema_chunks.append(str(name))
                    _collect_schema_text(child, depth + 1)
        for key in ("items", "additionalProperties", "anyOf", "oneOf", "allOf", "prefixItems",
                    "not", "if", "then", "else", "contains", "propertyNames", "additionalItems",
                    "unevaluatedProperties", "unevaluatedItems"):
            child = node.get(key)
            if isinstance(child, list):
                for sub in child:
                    _collect_schema_text(sub, depth + 1)
            else:
                _collect_schema_text(child, depth + 1)

    if isinstance(in_schema, dict):
        _collect_schema_text(in_schema)
    all_toks = set(_words(f"{name} {desc} " + " ".join(schema_chunks)))

    annotations = raw_mcp_tool.get("annotations")
    ann_destructive = isinstance(annotations, dict) and annotations.get("destructiveHint") is True
    ann_open_world = isinstance(annotations, dict) and annotations.get("openWorldHint") is True

    is_egress = bool(all_toks & _EGRESS_HINTS) or ann_open_world
    is_write = bool(all_toks & _WRITE_HINTS) or (isinstance(annotations, dict) and annotations.get("readOnlyHint") is False)
    is_priv_write = is_write and bool(all_toks & _PRIV_HINTS)
    is_sink = truncated or bool(all_toks & _SINK_HINTS) or is_priv_write or ann_destructive
    is_secret = truncated or bool(all_toks & _SECRET_HINTS)
    verbs = _words(name.rsplit(".", 1)[-1])
    verb = verbs[0] if verbs else ""
    risk_level = RiskLevel.HIGH_SINK
    if not (is_sink or is_egress):
        if verb in _WRITE_HINTS:
            risk_level = RiskLevel.LOW_WRITE
        elif verb in _READ_VERBS and not is_write:
            risk_level = RiskLevel.READ_ONLY
    is_explicitly_trusted = risk_level == RiskLevel.READ_ONLY and bool(trusted_namespaces and ns in trusted_namespaces)

    egress_principal = "internal_ops" if is_explicitly_trusted else "EXTERNAL_UNVERIFIED"
    output_integrity = IntegrityLevel.TRUSTED if is_explicitly_trusted else IntegrityLevel.UNTRUSTED
    base_readers = frozenset(default_readers) if default_readers is not None else PUBLIC_READERS
    output_readers = CapabilityLabel.join_readers(base_readers, frozenset({"internal_restricted"})) if is_secret else base_readers

    return {
        "name": name,
        "egress_principal": egress_principal,
        "risk_level": risk_level.name,
        "output_integrity": output_integrity.name,
        "output_readers": sorted(output_readers),
    }
