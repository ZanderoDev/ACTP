"""Optional preflight checks and per-execution accounting for ACTP-IR."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Optional

from .ir import CompiledStep
from .labels import ACTPError


@dataclass(frozen=True)
class PlanOptions:
    strict_types: bool = False
    fuse_filter_count: bool = False
    max_tool_sites: Optional[int] = None
    max_pipeline_rows: Optional[int] = None

    def __post_init__(self):
        for flag in (self.strict_types, self.fuse_filter_count):
            if type(flag) is not bool:
                raise ValueError("Planning flags must be booleans")
        for limit in (self.max_tool_sites, self.max_pipeline_rows):
            if limit is not None and (type(limit) is not int or limit < 0):
                raise ValueError("Plan limits must be non-negative integers or None")

    def verify(self, steps: list[CompiledStep]) -> None:
        if self.max_tool_sites is not None:
            sites = sum(
                isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                for step in steps
                for n in ast.walk(step.expr)
            )
            if sites > self.max_tool_sites:
                raise ACTPError("BUDGET_EXCEEDED", "Too many tool call sites in plan.")
        if self.strict_types:
            env = {}
            for step in steps:
                kind = _infer(step.expr, env)
                if step.target is not None:
                    env[step.target] = kind


# Unknown tool outputs remain dynamic. Predicate names refer to row fields.
_INPUTS = {
    "select": (dict, list),
    "sort": (list,),
    "group_count": (list,),
    "join": (list,),
    "filter": (list, str),
    "slice": (list, str),
    "count": (list, dict, str),
}


def _infer(node: ast.AST, env: dict) -> Optional[type]:
    if isinstance(node, ast.Constant):
        return type(node.value)
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, (ast.List, ast.Tuple, ast.Dict)):
        for child in ast.iter_child_nodes(node):
            _infer(child, env)
        return (
            dict
            if isinstance(node, ast.Dict)
            else list
            if isinstance(node, ast.List)
            else tuple
        )
    if isinstance(node, ast.Call):
        args = [_infer(arg, env) for arg in node.args]
        for kw in node.keywords:
            _infer(kw.value, env)
        if isinstance(node.func, ast.Name):
            if node.func.id == "template":
                return str
            if node.func.id == "branch" and args[1] == args[2]:
                return args[1]
        return None
    if isinstance(node, ast.BinOp):
        source = _infer(node.left, env)
        call = node.right
        op = call.func.id
        if source is not None and op in _INPUTS and source not in _INPUTS[op]:
            raise ACTPError("TYPE_ERROR", f"{op}() cannot consume {source.__name__}.")
        if op != "filter":
            args = [_infer(arg, env) for arg in call.args]
            for kw in call.keywords:
                _infer(kw.value, env)
            if op == "join" and args[0] not in (list, None):
                raise ACTPError("TYPE_ERROR", "join() requires a list on the right.")
        return {
            "count": int,
            "group_count": dict,
            "sort": list,
            "join": list,
            "lines": str,
        }.get(op, source)
    return None


@dataclass
class RowBudget:
    remaining: Optional[int]

    def charge(self, rows: int) -> None:
        if self.remaining is not None:
            if rows > self.remaining:
                raise ACTPError(
                    "BUDGET_EXCEEDED", "Cumulative pipeline input limit exceeded."
                )
            self.remaining -= rows

    def consume(self, data) -> None:
        if self.remaining is not None:
            if isinstance(data, (list, dict)):
                self.charge(len(data))
            elif isinstance(data, str):
                self.charge(len(data.splitlines()))
