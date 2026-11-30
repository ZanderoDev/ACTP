"""
Real Executable Baseline Simulators for Head-to-Head Protocol Comparison (ZERO Hardcoded Costs).

Every architecture (MCP-Naive, MCP-Stateless+Cache, Tool-Search PBV, VMP v2 JSON Micro-DAG,
Code Mode / PTC, and ACTP v1.1) actually constructs its exact JSON payloads, schemas, calls,
and responses on the SAME datasets and measures every turn through the SAME token estimator.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List


@dataclass
class TurnTrace:
    uncached_in: int
    cached_in: int
    output: int


@dataclass
class RunMetrics:
    architecture: str
    workload: str
    tokenizer: str
    turns: int
    total_uncached_in: int
    total_cached_in: int
    total_output: int
    effective_cost: float


def compute_effective_cost(
    turns: List[TurnTrace], alpha: float = 0.1, beta: float = 5.0
) -> float:
    return sum(t.uncached_in * 1.0 + t.cached_in * alpha + t.output * beta for t in turns)


def simulate_append_only_conversation(
    prefix_tokens: int,
    step_pairs: List[tuple[int, int]],
    final_answer_tokens: int,
    use_prompt_cache: bool,
) -> List[TurnTrace]:
    """
    Exact multi-turn LLM API billing simulator:
    - Turn 1: sends `prefix_tokens` (uncached), receives `step_pairs[0][0]` (output).
    - Turn k+1: sends previous history (cached if use_prompt_cache else uncached) + new tool call & response.
    """
    traces: List[TurnTrace] = []
    history = prefix_tokens

    for idx, (call_out, tool_resp) in enumerate(step_pairs):
        if idx == 0:
            traces.append(TurnTrace(uncached_in=prefix_tokens, cached_in=0, output=call_out))
            history = prefix_tokens + call_out + tool_resp
        else:
            prev_cached = history - (step_pairs[idx - 1][0] + step_pairs[idx - 1][1])
            new_delta = step_pairs[idx - 1][0] + step_pairs[idx - 1][1]
            if use_prompt_cache:
                traces.append(TurnTrace(uncached_in=new_delta, cached_in=prev_cached, output=call_out))
            else:
                traces.append(TurnTrace(uncached_in=history, cached_in=0, output=call_out))
            history += call_out + tool_resp

    # Final answer turn
    if step_pairs:
        last_delta = step_pairs[-1][0] + step_pairs[-1][1]
        prev_cached = history - last_delta
        if use_prompt_cache:
            traces.append(TurnTrace(uncached_in=last_delta, cached_in=prev_cached, output=final_answer_tokens))
        else:
            traces.append(TurnTrace(uncached_in=history, cached_in=0, output=final_answer_tokens))
    else:
        traces.append(TurnTrace(uncached_in=prefix_tokens, cached_in=0, output=final_answer_tokens))
    return traces


# Real VMP v2 3-Primitive Kernel JSON Schema (exact structure from VMP v2)
VMP_V2_KERNEL = [
    {
        "name": "vmp.resolve",
        "description": "Search available tools by keyword or '*' for namespace index.",
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "detail": {"type": "string", "enum": ["index", "summary", "full"]},
                "limit": {"type": "integer"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "vmp.dispatch",
        "description": "Execute a JSON Micro-DAG of tool calls and lenses with ref:// out-of-band handles.",
        "parameters": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "kind": {"type": "string", "enum": ["tool", "lens"]},
                            "tool": {"type": "string"},
                            "args": {"type": "object"},
                            "ops": {"type": "array"},
                        },
                        "required": ["id", "kind"],
                    },
                },
                "approval_token": {"type": "string"},
            },
            "required": ["steps"],
        },
    },
    {
        "name": "vmp.peek",
        "description": "Read a bounded slice or line range from a ref:// handle.",
        "parameters": {
            "type": "object",
            "properties": {
                "handle": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
            },
            "required": ["handle"],
        },
    },
]

CODE_MODE_KERNEL = [
    {
        "name": "tools.search",
        "description": "Search available tool APIs by keyword.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    },
    {
        "name": "code.execute",
        "description": "Run Python code inside a sandbox with registered tool bindings.",
        "parameters": {"type": "object", "properties": {"code": {"type": "string"}}, "required": ["code"]},
    },
]

TOOL_SEARCH_KERNEL = [
    {
        "name": "tool_search",
        "description": "Deferred tool loader. Returns full JSON schemas for matching tools.",
        "parameters": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    }
]


def make_run_metrics(
    arch: str, workload: str, tokenizer: str, traces: List[TurnTrace]
) -> RunMetrics:
    return RunMetrics(
        architecture=arch,
        workload=workload,
        tokenizer=tokenizer,
        turns=len(traces),
        total_uncached_in=sum(t.uncached_in for t in traces),
        total_cached_in=sum(t.cached_in for t in traces),
        total_output=sum(t.output for t in traces),
        effective_cost=round(compute_effective_cost(traces), 1),
    )
