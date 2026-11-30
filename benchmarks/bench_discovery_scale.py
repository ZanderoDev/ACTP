"""
500-Tool Enterprise Discovery Benchmark:
Compares Pure BM25+Trigram (zero-dependency) vs Hybrid BM25 + TF-IDF SVD (numpy)
on both lexical/synonym queries and hard zero-keyword-overlap semantic queries.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.actp_core import ACTPBroker, IntegrityLevel, PUBLIC_READERS, RiskLevel, ToolSpec


def _build_500_tool_broker(semantic_scorer=None) -> ACTPBroker:
    broker = ACTPBroker(semantic_scorer=semantic_scorer)
    gold_tools = [
        ("logs.query_prod", "logs", "Search production application logs by service and severity"),
        ("tickets.create", "tickets", "Open an incident record for engineering triage"),
        ("k8s.rollout_restart", "k8s", "Restart Kubernetes deployment pods in a cluster namespace"),
        ("billing.get_invoice", "billing", "Retrieve customer monthly invoice and payment charge status"),
        ("git.list_commits", "git", "List recent repository commits on a target branch"),
        ("pager.notify_oncall", "pager", "Send urgent alert notification to the on-call engineer"),
        ("db.run_readonly_sql", "db", "Execute a read-only SQL query against analytics warehouse"),
        ("crm.find_account", "crm", "Look up enterprise customer account and contract renewal date"),
        ("vault.rotate_key", "vault", "Rotate an API credential or encryption key in secret manager"),
        ("metrics.p99_latency", "metrics", "Query p99 HTTP latency time series for a microservice"),
        ("docs.search_rfc", "docs", "Find internal architecture RFC and technical design documents"),
        ("ci.trigger_build", "ci", "Start a continuous integration pipeline build for a repo"),
    ]
    for name, ns, summary in gold_tools:
        broker.register_tool(ToolSpec(
            name=name, namespace=ns, summary=summary,
            input_schema={"type": "object", "properties": {"id": {"type": "string"}}},
            output_integrity=IntegrityLevel.TRUSTED, output_readers=PUBLIC_READERS,
            risk_level=RiskLevel.READ_ONLY, handler=lambda a: {},
        ))

    domains = ["logs", "tickets", "k8s", "billing", "git", "pager", "db", "crm", "vault", "metrics", "docs", "ci", "hr", "slack", "s3", "dns"]
    verbs = ["list", "get", "update", "archive", "export", "audit", "sync", "validate", "describe", "check"]
    for i in range(500 - len(gold_tools)):
        d = domains[i % len(domains)]
        v = verbs[(i // len(domains)) % len(verbs)]
        broker.register_tool(ToolSpec(
            name=f"{d}.{v}_item_{i:03d}", namespace=d,
            summary=f"{v.capitalize()} operational resource #{i} in {d} platform with pagination",
            input_schema={"type": "object", "properties": {"id": {"type": "string"}}},
            output_integrity=IntegrityLevel.TRUSTED, output_readers=PUBLIC_READERS,
            risk_level=RiskLevel.READ_ONLY, handler=lambda a: {},
        ))
    return broker


class CharNgramSVDScorer:
    """Lightweight local numpy TF-IDF + Truncated SVD semantic-ish scorer (no external API)."""

    def __init__(self, specs: List[ToolSpec], dim: int = 32):
        self.names = [s.name for s in specs]
        docs = [f"{s.name} {s.namespace} {s.summary}".lower() for s in specs]
        vocab: Dict[str, int] = {}
        doc_grams: List[List[str]] = []
        for d in docs:
            grams = re.findall(r"[a-z0-9]+", d) + [d[i:i + 4] for i in range(max(0, len(d) - 3))]
            doc_grams.append(grams)
            for g in set(grams):
                if g not in vocab:
                    vocab[g] = len(vocab)
        self.vocab = vocab
        mat = np.zeros((len(docs), len(vocab)), dtype=np.float32)
        for row_i, grams in enumerate(doc_grams):
            for g in grams:
                mat[row_i, vocab[g]] += 1.0
        df = np.sum(mat > 0, axis=0)
        self.idf = np.log((len(docs) + 1.0) / (df + 1.0)) + 1.0
        tfidf = mat * self.idf
        u, s, vt = np.linalg.svd(tfidf, full_matrices=False)
        k = min(dim, len(s))
        self.vt_k = vt[:k, :]
        proj = u[:, :k] * s[:k]
        norms = np.linalg.norm(proj, axis=1, keepdims=True) + 1e-9
        self.doc_vecs = proj / norms

    def __call__(self, query: str, specs: List[ToolSpec]) -> Dict[str, float]:
        q = query.lower()
        grams = re.findall(r"[a-z0-9]+", q) + [q[i:i + 4] for i in range(max(0, len(q) - 3))]
        q_vec = np.zeros(len(self.vocab), dtype=np.float32)
        for g in grams:
            idx = self.vocab.get(g)
            if idx is not None:
                q_vec[idx] += 1.0
        q_vec *= self.idf
        q_proj = self.vt_k @ q_vec
        q_norm = np.linalg.norm(q_proj) + 1e-9
        sims = self.doc_vecs @ (q_proj / q_norm)
        return {self.names[i]: float(max(0.0, sims[i])) for i in range(len(self.names))}


def run_discovery_benchmark(out_json: Path | None = None) -> Dict[str, Any]:
    eval_queries = [
        ("create bug report", "tickets.create", "lexical"),
        ("restart container pod deployment", "k8s.rollout_restart", "lexical"),
        ("fetch customer payment invoice", "billing.get_invoice", "lexical"),
        ("page oncall engineer alert", "pager.notify_oncall", "lexical"),
        ("rotate secret api key", "vault.rotate_key", "lexical"),
        ("check p99 latency metrics", "metrics.p99_latency", "lexical"),
        ("search production error logs", "logs.query_prod", "lexical"),
        ("list recent git branch commits", "git.list_commits", "lexical"),
        ("who is paying us next month", "crm.find_account", "semantic_hard"),
        ("kick off automated test suite", "ci.trigger_build", "semantic_hard"),
        ("pull numbers from bigquery table", "db.run_readonly_sql", "semantic_hard"),
        ("where did we write the system blueprint", "docs.search_rfc", "semantic_hard"),
    ]

    def _eval(mode_name: str, use_svd: bool) -> Dict[str, Any]:
        base = _build_500_tool_broker()
        scorer = CharNgramSVDScorer(list(base.tools.values())) if use_svd else None
        base.close()
        broker = _build_500_tool_broker(semantic_scorer=scorer)
        try:
            h1_lex = h5_lex = n_lex = 0
            h1_sem = h5_sem = n_sem = 0
            mrr = 0.0
            lats: List[float] = []
            details = []
            for q, expected, kind in eval_queries:
                t0 = time.perf_counter()
                res = broker.find(q, detail="compact", k=5)
                lats.append((time.perf_counter() - t0) * 1000.0)
                names = [sig.split("(")[0] for sig in res["t"]]
                rank = (names.index(expected) + 1) if expected in names else 0
                if rank > 0:
                    mrr += 1.0 / rank
                if kind == "lexical":
                    n_lex += 1
                    h1_lex += int(rank == 1)
                    h5_lex += int(rank > 0)
                else:
                    n_sem += 1
                    h1_sem += int(rank == 1)
                    h5_sem += int(rank > 0)
                details.append({"query": q, "kind": kind, "expected": expected, "rank": rank, "top3": names[:3]})
            return {
                "mode": mode_name,
                "catalog_size": len(broker.tools),
                "median_latency_ms": round(statistics.median(lats), 2),
                "lexical_recall_at_1_pct": round(h1_lex / n_lex * 100, 1),
                "lexical_recall_at_5_pct": round(h5_lex / n_lex * 100, 1),
                "semantic_hard_recall_at_1_pct": round(h1_sem / n_sem * 100, 1),
                "semantic_hard_recall_at_5_pct": round(h5_sem / n_sem * 100, 1),
                "overall_mrr_at_5": round(mrr / len(eval_queries), 3),
                "details": details,
            }
        finally:
            broker.close()

    summary = {
        "bm25_trigram_only": _eval("BM25+Trigram (pure stdlib)", False),
        "bm25_trigram_svd": _eval("Hybrid BM25+Trigram+SVD (numpy)", True),
    }
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = run_discovery_benchmark(ROOT / "results" / "discovery_500_tools.json")
    for k, v in res.items():
        print(f"{v['mode']}: lex R@5={v['lexical_recall_at_5_pct']}% | hard-sem R@5={v['semantic_hard_recall_at_5_pct']}% | MRR@5={v['overall_mrr_at_5']} | med={v['median_latency_ms']}ms")
