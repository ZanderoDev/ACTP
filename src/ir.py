"""Plan compiler, template rendering and predicate evaluation."""
from __future__ import annotations

import ast
import math
import re
import warnings
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

from .labels import ACTPError
from .schema import _enum_equal
from .linear_regex import MAX_REGEX_INPUT_CHARS, linear_regex_search, validate_safe_regex


_SAFE_TEMPLATE_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{([^{}]*)\}")
_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
MAX_TEMPLATE_OUTPUT_CHARS = 65_536


def _template_parts(fmt: str):
    end = 0
    count = 0
    for match in _SAFE_TEMPLATE_PLACEHOLDER.finditer(fmt):
        literal = fmt[end:match.start()]
        if "{" in literal or "}" in literal:
            raise ACTPError("UNSAFE_TEMPLATE", "Unbalanced or nested template braces.")
        key = match.group(1)
        if key is not None:
            if not _IDENT_RE.fullmatch(key) or key.startswith("__"):
                raise ACTPError("UNSAFE_TEMPLATE", "Expected a simple placeholder name.")
            count += 1
            if count > 32:
                raise ACTPError("BUDGET_EXCEEDED", "template() permits at most 32 placeholders.")
        end = match.end()
        yield match
    if "{" in fmt[end:] or "}" in fmt[end:]:
        raise ACTPError("UNSAFE_TEMPLATE", "Unbalanced template braces.")


def safe_template_render(fmt: str, kv_vals: Dict[str, Any]) -> str:
    # Protect doubled braces while scanning placeholders. Substituted values
    # are never interpreted again.
    matches = list(_template_parts(fmt))
    out_parts: List[str] = []
    total_len = 0
    last_end = 0
    for m in matches:
        lit = fmt[last_end:m.start()]
        total_len += len(lit)
        out_parts.append(lit)
        key = m.group(1)
        if key is None:
            out_parts.append(m.group(0)[0])
            total_len += 1
            last_end = m.end()
            continue
        if key not in kv_vals:
            raise ACTPError("TEMPLATE_KEY_ERROR", f"Missing template variable '{key}'.")
        rep = str(kv_vals[key])
        total_len += len(rep)
        if total_len > MAX_TEMPLATE_OUTPUT_CHARS:
            raise ACTPError("BUDGET_EXCEEDED", f"template() output exceeded {MAX_TEMPLATE_OUTPUT_CHARS} chars.")
        out_parts.append(rep)
        last_end = m.end()
    tail = fmt[last_end:]
    if total_len + len(tail) > MAX_TEMPLATE_OUTPUT_CHARS:
        raise ACTPError("BUDGET_EXCEEDED", f"template() output exceeded {MAX_TEMPLATE_OUTPUT_CHARS} chars.")
    out_parts.append(tail)
    return "".join(out_parts)


@dataclass
class CompiledStep:
    target: Optional[str]
    is_return: bool
    expr: ast.AST


class _SignedLiterals(ast.NodeTransformer):
    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
        if (isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant)
                and type(node.operand.value) in (int, float)):
            return ast.copy_location(ast.Constant(value=-node.operand.value), node)
        return self.generic_visit(node)


class ACTPCompiler:
    ALLOWED_PIPES = {"filter", "select", "sort", "group_count", "join", "slice", "lines", "count"}
    ALLOWED_BUILTINS = {"cap", "q_extract", "template", "branch", "get"}
    MAX_STEPS = 32

    def compile(self, plan_src: str) -> List[CompiledStep]:
        if not isinstance(plan_src, str):
            raise ACTPError("COMPILE_ERROR", "ACTP plan must be a string.")
        if not plan_src or not plan_src.strip():
            raise ACTPError("COMPILE_ERROR", "Empty ACTP plan.")
        if len(plan_src) > 16384:
            raise ACTPError("BUDGET_EXCEEDED", "Plan source exceeds 16KB safety limit.")
        if "\x00" in plan_src:
            raise ACTPError("COMPILE_ERROR", "Plan source must not contain null bytes.")
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(plan_src, mode="exec")
        except (SyntaxError, RecursionError, ValueError) as exc:
            raise ACTPError("COMPILE_ERROR", f"Syntax/depth error: {exc}") from exc
        if sum(1 for _ in ast.walk(tree)) > 300:
            raise ACTPError("BUDGET_EXCEEDED", "Plan AST exceeds 300-node safety limit.")
        def _ast_depth(n: ast.AST, d: int = 0) -> int:
            if d > 20:
                raise ACTPError("BUDGET_EXCEEDED", "Plan AST nesting depth exceeds 20.")
            kids = list(ast.iter_child_nodes(n))
            return d if not kids else max(_ast_depth(c, d + 1) for c in kids)
        _ast_depth(tree)

        # ACTP-IR allows a sign on a numeric literal, not general unary arithmetic.
        # Count the original nodes before folding and keep bool distinct from int.
        _SignedLiterals().visit(tree)

        body = tree.body
        if not body:
            raise ACTPError("COMPILE_ERROR", "Empty ACTP plan.")
        if len(body) > self.MAX_STEPS:
            raise ACTPError("BUDGET_EXCEEDED", f"Plan has {len(body)} steps; max allowed is {self.MAX_STEPS}.")

        defined: Set[str] = set()
        steps: List[CompiledStep] = []
        for idx, stmt in enumerate(body):
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                    raise ACTPError("COMPILE_ERROR", "Only simple single-variable assignment (x = expr) is allowed.")
                var_name = stmt.targets[0].id
                if var_name.startswith("__"):
                    raise ACTPError("COMPILE_ERROR", f"Dunder identifier '{var_name}' is forbidden.")
                self._validate_expr(stmt.value, defined)
                defined.add(var_name)
                steps.append(CompiledStep(target=var_name, is_return=False, expr=stmt.value))
            elif isinstance(stmt, ast.Return):
                if stmt.value is None:
                    raise ACTPError("COMPILE_ERROR", "Bare 'return' without expression is disallowed.")
                if idx != len(body) - 1:
                    raise ACTPError("COMPILE_ERROR", "'return' must be the final statement in the DAG.")
                self._validate_expr(stmt.value, defined)
                steps.append(CompiledStep(target=None, is_return=True, expr=stmt.value))
            elif isinstance(stmt, ast.Expr) and idx == len(body) - 1:
                self._validate_expr(stmt.value, defined)
                steps.append(CompiledStep(target=None, is_return=True, expr=stmt.value))
            else:
                raise ACTPError("TOTALITY_VIOLATION", f"Construct '{type(stmt).__name__}' is forbidden in ACTP-IR.")
        return steps

    def _validate_expr(self, node: ast.AST, defined: Set[str]) -> None:
        if isinstance(node, ast.Constant):
            v = node.value
            if not isinstance(v, (str, int, float, bool, type(None))):
                raise ACTPError("COMPILE_ERROR", f"Non-JSON constant literal '{type(v).__name__}' is disallowed.")
            if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
                raise ACTPError("COMPILE_ERROR", "Non-finite float constant (NaN/Infinity) is disallowed.")
            return
        if isinstance(node, ast.Name):
            if node.id.startswith("__"):
                raise ACTPError("COMPILE_ERROR", f"Forbidden dunder name '{node.id}'.")
            if node.id not in defined:
                raise ACTPError("COMPILE_ERROR", f"Undefined variable '{node.id}'.")
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            for elt in node.elts:
                self._validate_expr(elt, defined)
            return
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if k is None:
                    raise ACTPError("COMPILE_ERROR", "Dict unpacking (**x) is disallowed.")
                self._validate_expr(k, defined)
                self._validate_expr(v, defined)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            self._validate_expr(node.left, defined)
            self._validate_pipe_op(node.right, defined)
            return
        if isinstance(node, ast.Call):
            self._validate_call(node, defined)
            return
        raise ACTPError("TOTALITY_VIOLATION", f"Disallowed expression node: '{type(node).__name__}'.")

    def _validate_call(self, node: ast.Call, defined: Set[str]) -> None:
        if isinstance(node.func, ast.Name):
            if node.func.id not in self.ALLOWED_BUILTINS:
                raise ACTPError("COMPILE_ERROR", f"Unknown builtin '{node.func.id}'. Tool calls must use 'namespace.tool(...)' syntax.")
            if node.func.id == "template":
                if len(node.args) != 1 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                    raise ACTPError("COMPILE_ERROR", "template() requires exactly 1 literal format string positional arg.")
                for m in _template_parts(node.args[0].value):
                    if m[1] is not None and not any(kw.arg == m[1] for kw in node.keywords):
                        raise ACTPError("TEMPLATE_KEY_ERROR", f"Missing template variable '{m[1]}'.")
            elif node.func.id == "get":
                if len(node.args) != 2 or node.keywords or not isinstance(node.args[1], ast.Constant) or not isinstance(node.args[1].value, str):
                    raise ACTPError("COMPILE_ERROR", "get(obj, 'key') requires 2 positional args (target, string literal key) and no keywords.")
                k_str = node.args[1].value
                if not k_str or k_str.startswith("__"):
                    raise ACTPError("AST_SANDBOX_VIOLATION", f"Disallowed key '{k_str}' in get().")
            elif node.func.id == "cap":
                if len(node.args) != 1 or node.keywords:
                    raise ACTPError("COMPILE_ERROR", "cap(handle) requires exactly 1 positional arg and no keywords.")
            elif node.func.id == "branch":
                if len(node.args) != 3 or node.keywords:
                    raise ACTPError("COMPILE_ERROR", "branch(cond, then_expr, else_expr) requires exactly 3 positional args.")
            elif node.func.id == "q_extract":
                if len(node.args) != 1 or len(node.keywords) != 1 or node.keywords[0].arg != "schema":
                    raise ACTPError("COMPILE_ERROR", "q_extract(src, schema={...}) requires 1 positional arg and schema={...} keyword.")
            for a in node.args:
                self._validate_expr(a, defined)
            seen_b_kw: Set[str] = set()
            for kw in node.keywords:
                if kw.arg is None:
                    raise ACTPError("COMPILE_ERROR", "**kwargs unpacking is disallowed.")
                if kw.arg in seen_b_kw:
                    raise ACTPError("COMPILE_ERROR", f"Duplicate keyword argument '{kw.arg}'.")
                seen_b_kw.add(kw.arg)
                self._validate_expr(kw.value, defined)
            return
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id.startswith("__") or node.func.attr.startswith("__"):
                raise ACTPError("COMPILE_ERROR", "Dunder tool/namespace names are forbidden.")
            if node.args:
                raise ACTPError("COMPILE_ERROR", "Tool calls must use named keyword arguments (ns.fn(k=v)).")
            seen_t_kw: Set[str] = set()
            for kw in node.keywords:
                if kw.arg is None:
                    raise ACTPError("COMPILE_ERROR", "**kwargs unpacking is disallowed.")
                if kw.arg in seen_t_kw:
                    raise ACTPError("COMPILE_ERROR", f"Duplicate keyword argument '{kw.arg}'.")
                seen_t_kw.add(kw.arg)
                self._validate_expr(kw.value, defined)
            return
        raise ACTPError("COMPILE_ERROR", "Calls must be 'ns.tool(k=v)' or allowed builtins.")

    def _validate_pipe_op(self, node: ast.AST, defined: Set[str]) -> None:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            raise ACTPError("COMPILE_ERROR", "Pipe right-hand side must be an operator call.")
        op = node.func.id
        if op not in self.ALLOWED_PIPES:
            hint = f" {op}() is a function: call {op}(x, ...) instead." if op in self.ALLOWED_BUILTINS else ""
            raise ACTPError("COMPILE_ERROR", f"Unknown pipe operator '{op}'.{hint}")
        for kw in node.keywords:
            if kw.arg is None:
                raise ACTPError("COMPILE_ERROR", f"**kwargs unpacking is disallowed in {op}().")
        if op == "filter":
            if len(node.args) != 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "filter() takes exactly 1 predicate expression.")
            for part in ast.walk(node.args[0]):
                if isinstance(part, ast.Constant):
                    self._validate_expr(part, set())
            self._validate_predicate(node.args[0])
            return
        if op == "select":
            if len(node.args) < 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "select() requires at least 1 field argument and no keywords.")
        elif op == "sort":
            if len(node.args) != 1 or any(kw.arg != "desc" for kw in node.keywords) or len(node.keywords) > 1:
                raise ACTPError("COMPILE_ERROR", "sort(field, desc=False) requires 1 positional field arg and optional desc keyword.")
        elif op == "group_count":
            if len(node.args) != 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "group_count(field) requires exactly 1 positional field arg.")
        elif op == "join":
            if len(node.args) != 1 or len(node.keywords) != 1 or node.keywords[0].arg != "on":
                raise ACTPError("COMPILE_ERROR", "join(other, on='key') requires 1 positional dataset arg and required on= keyword.")
        elif op in ("slice", "lines"):
            if len(node.args) not in (1, 2) or node.keywords:
                raise ACTPError("COMPILE_ERROR", f"{op}(start[, end]) requires 1 or 2 positional args and no keywords.")
        elif op == "count":
            if node.args or node.keywords:
                raise ACTPError("COMPILE_ERROR", "count() takes no arguments.")
        for a in node.args:
            self._validate_expr(a, defined)
        for kw in node.keywords:
            self._validate_expr(kw.value, defined)

    def _validate_predicate(self, node: ast.AST) -> None:
        if any(isinstance(n, ast.Name) and n.id.startswith("__") for n in ast.walk(node)):
            raise ACTPError("COMPILE_ERROR", "Dunder identifiers are forbidden in filters.")
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            for v in node.values:
                self._validate_predicate(v)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self._validate_predicate(node.operand)
            return
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1 or len(node.comparators) != 1:
                raise ACTPError("COMPILE_ERROR", "Chained comparisons are disallowed; use 'and'.")
            op = node.ops[0]
            if not isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)):
                raise ACTPError("COMPILE_ERROR", f"Unsupported predicate operator '{type(op).__name__}'.")
            if not isinstance(node.left, (ast.Name, ast.Constant)):
                raise ACTPError("COMPILE_ERROR", "Predicate left operand must be field name or literal.")
            rhs_n = node.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(rhs_n, (ast.List, ast.Tuple)):
                if not all(isinstance(elt, ast.Constant) for elt in rhs_n.elts):
                    raise ACTPError("COMPILE_ERROR", "Predicate in/not in list literal must contain only constants.")
            elif not isinstance(rhs_n, (ast.Name, ast.Constant)):
                raise ACTPError("COMPILE_ERROR", "Predicate right operand must be field name or literal.")
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("contains", "regex"):
            if (
                len(node.args) != 2
                or node.keywords
                or not isinstance(node.args[0], ast.Name)
                or not isinstance(node.args[1], ast.Constant)
                or not isinstance(node.args[1].value, str)
            ):
                raise ACTPError("COMPILE_ERROR", f"{node.func.id}(field, 'pattern') requires field name, string literal, and no keywords.")
            if node.func.id == "regex":
                validate_safe_regex(str(node.args[1].value))
            return
        raise ACTPError("COMPILE_ERROR", f"Invalid filter predicate node: '{type(node).__name__}'.")


def _eval_predicate(pred: ast.AST, row: Any, regex_budget: Optional[List[int]] = None) -> bool:
    def _val(n: ast.AST) -> Any:
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            return row.get(n.id) if isinstance(row, dict) else row
        if isinstance(n, (ast.List, ast.Tuple)):
            return [e.value for e in n.elts if isinstance(e, ast.Constant)]
        return None

    if isinstance(pred, ast.BoolOp):
        if isinstance(pred.op, ast.And):
            return all(_eval_predicate(v, row, regex_budget) for v in pred.values)
        return any(_eval_predicate(v, row, regex_budget) for v in pred.values)
    if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
        return not _eval_predicate(pred.operand, row, regex_budget)
    if isinstance(pred, ast.Call) and isinstance(pred.func, ast.Name):
        raw = _val(pred.args[0])
        if raw is None:
            return False
        field_val = str(raw)
        pat = str(pred.args[1].value)
        if pred.func.id == "contains":
            return pat in field_val
        if pred.func.id == "regex":
            if len(field_val) > MAX_REGEX_INPUT_CHARS:
                raise ACTPError("BUDGET_EXCEEDED", f"regex() input exceeds {MAX_REGEX_INPUT_CHARS} chars safety cap.")
            if regex_budget is not None:
                regex_budget[0] -= len(field_val)
                if regex_budget[0] < 0:
                    raise ACTPError("BUDGET_EXCEEDED", "Per-plan cumulative regex scan character budget exceeded.")
            return linear_regex_search(pat, field_val)
    if isinstance(pred, ast.Compare):
        lhs = _val(pred.left)
        rhs = _val(pred.comparators[0])
        op = pred.ops[0]
        if isinstance(op, ast.Eq):
            return _enum_equal(lhs, rhs)
        if isinstance(op, ast.NotEq):
            return not _enum_equal(lhs, rhs)
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(rhs, str):
                contained = isinstance(lhs, str) and (lhs in rhs)
            elif isinstance(rhs, (list, tuple, set, frozenset)):
                contained = any(_enum_equal(lhs, item) for item in rhs)
            elif isinstance(rhs, dict):
                contained = any(_enum_equal(lhs, k) for k in rhs.keys())
            else:
                contained = False
            return contained if isinstance(op, ast.In) else (not contained)
        if isinstance(lhs, bool) or isinstance(rhs, bool) or lhs is None or rhs is None:
            return False
        if isinstance(lhs, (int, float)) and isinstance(rhs, (int, float)):
            # Preserve exact integer ordering above 2**53 and avoid float overflow.
            a, b = lhs, rhs
        elif isinstance(lhs, str) and isinstance(rhs, str):
            a, b = lhs, rhs
        else:
            return False  # Strict typed ordering: disallow cross-type string/number coercion
        if isinstance(op, ast.Lt):
            return a < b
        if isinstance(op, ast.LtE):
            return a <= b
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.GtE):
            return a >= b
    return False


def filter_rows(rows, predicate, regex_budget, check_deadline, count_only=False):
    """Evaluate in input order with one deadline check and predicate per row."""
    if count_only:
        total = 0
        for row in rows:
            check_deadline()
            if _eval_predicate(predicate, row, regex_budget):
                total += 1
        return total
    result = []
    for row in rows:
        check_deadline()
        if _eval_predicate(predicate, row, regex_budget):
            result.append(row)
    return result
