"""Tool specifications, value guards and schema validation."""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, List, Optional

from .labels import ACTPError, IntegrityLevel, RiskLevel
from .linear_regex import MAX_REGEX_INPUT_CHARS, linear_regex_search, validate_safe_regex


def _normalize_prop_schema(raw_prop: Any, _depth: int = 0) -> Dict[str, Any]:
    if not isinstance(raw_prop, dict) or _depth > 8:
        raise ACTPError("SCHEMA_VIOLATION", "Malformed or too deeply nested property schema.")
    out: Dict[str, Any] = {}
    for k, v in raw_prop.items():
        if k in {"anyOf", "oneOf", "allOf", "not", "$ref", "if", "then", "else",
                 "patternProperties", "unevaluatedProperties", "dependentRequired",
                 "dependentSchemas", "propertyNames", "prefixItems", "contains",
                 "additionalItems", "unevaluatedItems", "dependencies", "$dynamicRef", "$recursiveRef",
                 "uniqueItems", "multipleOf", "minProperties", "maxProperties"}:
            raise ACTPError("SCHEMA_VIOLATION", f"Unsupported schema constraint {k}.")
        if k == "additionalProperties":
            if isinstance(v, bool):
                out[k] = v
            elif isinstance(v, dict):
                out[k] = _normalize_prop_schema(v, _depth + 1)
        elif k == "enum":
            if isinstance(v, list):
                out[k] = v
        elif k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            if isinstance(v, (int, float)) and not isinstance(v, bool) and (type(v) is int or math.isfinite(v)):
                out[k] = v
        elif k in ("minLength", "maxLength", "minItems", "maxItems"):
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                out[k] = v
        elif k == "pattern":
            if isinstance(v, str):
                out[k] = v
        elif k == "items":
            if isinstance(v, dict):
                out[k] = _normalize_prop_schema(v, _depth + 1)
        elif k == "properties":
            if isinstance(v, dict):
                out[k] = {str(pk): _normalize_prop_schema(pv, _depth + 1) for pk, pv in v.items()}
        elif k == "required":
            if isinstance(v, list):
                if not all(isinstance(x, str) for x in v):
                    raise ACTPError("SCHEMA_VIOLATION", "Invalid required list.")
                out[k] = list(v)
        elif k == "type":
            if isinstance(v, str):
                out[k] = v
            elif isinstance(v, list) and v and all(isinstance(x, str) for x in v):
                out[k] = list(v)
        else:
            out[k] = v
        if k not in out:
            raise ACTPError("SCHEMA_VIOLATION", f"Malformed schema constraint {k}.")
        if k == "type":
            types = [v] if isinstance(v, str) else v
            if any(t not in ("string", "integer", "number", "boolean", "object", "array", "null") for t in types):
                raise ACTPError("SCHEMA_VIOLATION", "Unsupported schema type.")
    return out


def _normalize_input_schema(raw_schema: Any) -> Dict[str, Any]:
    out = _normalize_prop_schema(raw_schema)
    kinds = out.get("type", "object")
    if "object" not in (kinds if isinstance(kinds, list) else [kinds]):
        raise ACTPError("SCHEMA_VIOLATION", "Expected an object schema.")
    out.setdefault("properties", {})
    return out


VALID_VALUE_GUARD_OPS: FrozenSet[str] = frozenset({"==", "!=", "<", "<=", ">", ">=", "in", "startswith"})


@dataclass(frozen=True)
class ValueGuard:
    """
    Broker-side Declarative Linear Value Guard (ACTP v1.1.0).
    Loop-free deterministic predicate over a resolved JCS tool argument against either
    a static constant (`value`) or a TRUSTED session register/capability reference (`ref`, optional `ref_key`).
    Never supplied by the LLM; configured exclusively on ToolSpec or policies.toml.
    """
    arg: str
    op: str
    value: Any = None
    ref: Optional[str] = None
    ref_key: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.arg, str) or not self.arg:
            raise ACTPError("INVALID_VALUE_GUARD", "ValueGuard.arg must be a non-empty string.")
        if self.ref_key is not None and (not self.ref or not isinstance(self.ref_key, str) or not self.ref_key.strip()):
            raise ACTPError("INVALID_VALUE_GUARD", "ref_key requires a reference and a non-empty key.")
        if not isinstance(self.op, str) or self.op not in VALID_VALUE_GUARD_OPS:
            raise ACTPError("INVALID_VALUE_GUARD", f"Unsupported ValueGuard op '{self.op}'.")
        if self.ref is not None and self.value is not None:
            raise ACTPError("INVALID_VALUE_GUARD", "ValueGuard cannot specify both 'value' and 'ref'.")
        if self.ref is None and self.value is None and self.op in ("<", "<=", ">", ">=", "in", "startswith"):
            raise ACTPError("INVALID_VALUE_GUARD", f"ValueGuard op '{self.op}' requires a non-null 'value' or 'ref'.")


def _reject_float_value(val: Any, context: str, depth=0) -> None:
    if depth > 128 or (isinstance(val, dict) and any(not isinstance(k, str) for k in val)):
        raise ACTPError("GUARD_TYPE_MISMATCH", "Invalid guard nesting or object key.")
    if isinstance(val, (dict, list, tuple, set, frozenset)):
        for child in (val.values() if isinstance(val, dict) else val):
            _reject_float_value(child, context, depth + 1)
    if isinstance(val, float):
        raise ACTPError(
            "GUARD_TYPE_MISMATCH",
            f"Float values are disallowed in ValueGuard ({context}); use exact integers per JCS discipline.",
        )


def _strict_json_equal(a: Any, b: Any, *, membership: bool = False) -> bool:
    _reject_float_value(a, "lhs")
    _reject_float_value(b, "rhs")
    return _compare_checked(a, b, membership)


def _compare_checked(a, b, membership):
    if type(a) is not type(b):
        if membership:
            return False
        raise ACTPError(
            "GUARD_TYPE_MISMATCH",
            f"ValueGuard strict type mismatch: {type(a).__name__} vs {type(b).__name__}.",
        )
    # Visit every shared position, even when equality is already false.
    # A different value must never mask a type error in another field.
    if isinstance(a, dict):
        equal = a.keys() == b.keys()
        for key in sorted(a.keys() & b.keys()):
            equal &= _compare_checked(a[key], b[key], membership)
        return equal
    if isinstance(a, (list, tuple)):
        equal = len(a) == len(b)
        for x, y in zip(a, b):
            equal &= _compare_checked(x, y, membership)
        return equal
    return bool(a == b)


def _enum_equal(a, b, depth=0):
    if depth > 128:
        raise ACTPError("SCHEMA_VIOLATION", "Excessive nesting.")
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_enum_equal(a[k], b[k], depth + 1) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_enum_equal(x, y, depth + 1) for x, y in zip(a, b))
    return isinstance(a, bool) == isinstance(b, bool) and a == b


def check_static_guards(guards, args):
    for guard in guards:
        if guard.ref is not None:
            raise ACTPError("INVALID_VALUE_GUARD", "Reference guard requires a native broker.")
        if guard.arg not in args or not _eval_value_guard_predicate(guard, args[guard.arg], guard.value):
            raise ACTPError("VALUE_GUARD_VIOLATION", f"Guard rejected {guard.arg}.")


def _eval_value_guard_predicate(guard: ValueGuard, lhs: Any, rhs: Any) -> bool:
    _reject_float_value(lhs, f"arg '{guard.arg}'")
    op = guard.op
    if op == "==":
        return _strict_json_equal(lhs, rhs)
    if op == "!=":
        return not _strict_json_equal(lhs, rhs)
    if op in ("<", "<=", ">", ">="):
        _reject_float_value(rhs, "rhs")
        if isinstance(lhs, bool) or isinstance(rhs, bool) or not isinstance(lhs, int) or not isinstance(rhs, int):
            raise ACTPError(
                "GUARD_TYPE_MISMATCH",
                f"ValueGuard '{guard.arg} {op} ...' requires exact int operands (got {type(lhs).__name__} and {type(rhs).__name__}).",
            )
        if op == "<":
            return lhs < rhs
        if op == "<=":
            return lhs <= rhs
        if op == ">":
            return lhs > rhs
        return lhs >= rhs
    if op == "startswith":
        if not isinstance(lhs, str) or not isinstance(rhs, str):
            raise ACTPError(
                "GUARD_TYPE_MISMATCH",
                f"ValueGuard '{guard.arg} startswith ...' requires str operands (got {type(lhs).__name__} and {type(rhs).__name__}).",
            )
        return lhs.startswith(rhs)
    if op == "in":
        if not isinstance(rhs, (list, tuple, set, frozenset)):
            raise ACTPError(
                "GUARD_TYPE_MISMATCH",
                f"ValueGuard '{guard.arg} in ...' requires a list/set RHS (got {type(rhs).__name__}).",
            )
        # Validate the entire domain even if an early candidate matches.
        _reject_float_value(rhs, "rhs")
        return any(_compare_checked(lhs, item, membership=True) for item in rhs)
    raise ACTPError("INVALID_VALUE_GUARD", f"Unsupported ValueGuard op '{op}'.")


@dataclass
class ToolSpec:
    name: str
    namespace: str
    summary: str
    input_schema: Dict[str, Any]
    output_integrity: IntegrityLevel
    output_readers: FrozenSet[str]
    risk_level: RiskLevel
    handler: Callable[[Dict[str, Any]], Any]
    egress_principal: str = "internal_ops"
    param_max_integrity: Dict[str, IntegrityLevel] = field(default_factory=dict)
    return_type: str = "obj"
    compensate: Optional[Callable[[Dict[str, Any], Any], None]] = None
    untrusted_metadata: bool = False
    schema_hash: str = ""
    value_guards: List[ValueGuard] = field(default_factory=list)
    execution_source: str = ""

    def __post_init__(self) -> None:
        self.input_schema = _normalize_input_schema(self.input_schema)
        if not isinstance(self.summary, str):
            self.summary = "" if self.summary is None else str(self.summary)
        if not self.schema_hash:
            self.schema_hash = self.compute_hash()

    def compute_hash(self) -> str:
        try:
            canonical = json.dumps(
                {"name": self.name, "summary": self.summary, "input_schema": self.input_schema},
                sort_keys=True, separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
        except (ValueError, TypeError, RecursionError) as exc:
            raise ACTPError("SCHEMA_VIOLATION", "Invalid JSON schema data.") from exc
        return hashlib.sha256(canonical).hexdigest()[:16]

    def compact_signature(self) -> str:
        schema = _normalize_input_schema(self.input_schema)
        props = schema.get("properties", {})
        req = set(schema.get("required", []))
        is_untrusted = self.untrusted_metadata or (self.egress_principal == "EXTERNAL_UNVERIFIED" and self.output_integrity >= IntegrityLevel.UNTRUSTED)
        parts = []
        for k, v in props.items():
            if not isinstance(v, dict):
                continue
            raw_t = v.get("type", "any")
            _tmap = {"string": "str", "integer": "int", "boolean": "bool", "array": "list", "object": "obj", "null": "null"}
            if isinstance(raw_t, list):
                t = "|".join(_tmap.get(str(x), str(x)) for x in raw_t[:4])
            else:
                t = _tmap.get(raw_t, str(raw_t)) if isinstance(raw_t, str) else "any"
            if "enum" in v and isinstance(v["enum"], list):
                if is_untrusted:
                    t = "enum"
                else:
                    t = "|".join(map(str, v["enum"][:5]))
            opt = "" if k in req else "?"
            safe_k = re.sub(r"[\x00-\x1f\x7f]+", "", str(k))[:48]
            parts.append(f"{safe_k}{opt}:{t}")
        rk = {RiskLevel.READ_ONLY: "R", RiskLevel.LOW_WRITE: "W", RiskLevel.HIGH_SINK: "H"}[self.risk_level]
        safe_name = re.sub(r"[\x00-\x1f\x7f]+", "", str(self.name))[:80] if is_untrusted else self.name
        tag = " [UNTRUSTED]" if is_untrusted else ""
        return f"{safe_name}({','.join(parts)})->{self.return_type} !{rk}{tag}"


def _validate_tree(value, depth=0):
    if depth > 128:
        raise ACTPError("SCHEMA_VIOLATION", "Excessive JSON nesting.")
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise ACTPError("SCHEMA_VIOLATION", "Object keys must be strings.")
        value = value.values()
    elif not isinstance(value, (list, tuple)):
        if isinstance(value, float) and not math.isfinite(value):
            raise ACTPError("SCHEMA_VIOLATION", "Non-finite number.")
        return
    for child in value:
        _validate_tree(child, depth + 1)


def validate_object_against_schema(tool_name: str, obj: Dict[str, Any], schema: Dict[str, Any], prefix: str = "") -> None:
    """Validates required keys, additionalProperties: False, types, enums, numeric & string bounds."""
    if not isinstance(obj, dict) or not all(isinstance(k, str) for k in obj):
        raise ACTPError("SCHEMA_VIOLATION", "Expected object with string keys.")
    _validate_tree(obj)
    schema = _normalize_input_schema(schema)
    if ("const" in schema and not _enum_equal(obj, schema["const"])) or (
            "enum" in schema and not any(_enum_equal(obj, x) for x in schema["enum"])):
        raise ACTPError("SCHEMA_VIOLATION", "Object violates const or enum.")
    props = schema.get("properties", {})
    req = set(schema.get("required", []))
    missing = req - set(obj.keys())
    if missing:
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}{'.' + prefix if prefix else ''}' missing required args: {sorted(missing)}")
    if schema.get("additionalProperties") is False:
        extra = set(obj.keys()) - set(props.keys())
        if extra:
            raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}{'.' + prefix if prefix else ''}' forbids additionalProperties: {sorted(extra)}")
    for k, val in obj.items():
        prop = props.get(k, schema.get("additionalProperties"))
        if isinstance(prop, dict):
            path = f"{prefix}.{k}" if prefix else k
            validate_arg_against_schema(tool_name, path, val, {path: prop})


def validate_arg_against_schema(tool_name: str, arg_name: str, val: Any, props: Dict[str, Any]) -> None:
    if not isinstance(props, dict) or arg_name not in props:
        return
    raw_p = props[arg_name]
    if not isinstance(raw_p, dict):
        raise ACTPError("SCHEMA_VIOLATION", "Malformed property schema.")
    p_schema = _normalize_prop_schema(raw_p)
    if "const" in p_schema and not _enum_equal(val, p_schema["const"]):
        raise ACTPError("SCHEMA_VIOLATION", "Value differs from const.")
    if type(val) in (int, float) and (
            ("exclusiveMinimum" in p_schema and val <= p_schema["exclusiveMinimum"])
            or ("exclusiveMaximum" in p_schema and val >= p_schema["exclusiveMaximum"])):
        raise ACTPError("SCHEMA_VIOLATION", "Value outside exclusive bounds.")
    if "enum" in raw_p and not isinstance(raw_p["enum"], list):
        raise ACTPError("SCHEMA_VIOLATION", f"Malformed 'enum' constraint in schema for '{tool_name}.{arg_name}'.")
    if "enum" in p_schema:
        if not any(_enum_equal(val, opt) for opt in p_schema["enum"]):
            raise ACTPError("SCHEMA_VIOLATION", f"Invalid enum value for '{tool_name}.{arg_name}'; allowed: {p_schema['enum']}")
    for _num_k in ("minimum", "maximum"):
        if _num_k in raw_p and _num_k not in p_schema:
            raise ACTPError("SCHEMA_VIOLATION", f"Malformed '{_num_k}' constraint in schema for '{tool_name}.{arg_name}'.")
    for _int_k in ("minLength", "maxLength", "minItems", "maxItems"):
        if _int_k in raw_p and _int_k not in p_schema:
            raise ACTPError("SCHEMA_VIOLATION", f"Malformed '{_int_k}' constraint in schema for '{tool_name}.{arg_name}'.")
    if "pattern" in raw_p and not isinstance(raw_p["pattern"], str):
        raise ACTPError("SCHEMA_VIOLATION", f"Malformed 'pattern' constraint in schema for '{tool_name}.{arg_name}'.")
    if "type" in raw_p and "type" not in p_schema:
        raise ACTPError("SCHEMA_VIOLATION", f"Malformed 'type' constraint in schema for '{tool_name}.{arg_name}'.")
    expected_t = p_schema.get("type")

    def _validate_single_type(et: str) -> None:
        if et == "null":
            if val is not None:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires null.")
        elif et == "integer":
            if not (isinstance(val, int) and not isinstance(val, bool)):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires integer.")
            if "minimum" in p_schema and val < p_schema["minimum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' below minimum {p_schema['minimum']}.")
            if "maximum" in p_schema and val > p_schema["maximum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' above maximum {p_schema['maximum']}.")
        elif et == "number":
            if not (isinstance(val, (int, float)) and not isinstance(val, bool) and (type(val) is int or math.isfinite(val))):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires finite number.")
            if "minimum" in p_schema and val < p_schema["minimum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' below minimum {p_schema['minimum']}.")
            if "maximum" in p_schema and val > p_schema["maximum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' above maximum {p_schema['maximum']}.")
        elif et == "string":
            if not isinstance(val, str):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires string.")
            if "minLength" in p_schema and len(val) < p_schema["minLength"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' shorter than minLength {p_schema['minLength']}.")
            if "maxLength" in p_schema and len(val) > p_schema["maxLength"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' longer than maxLength {p_schema['maxLength']}.")
            if "pattern" in p_schema:
                if len(val) > MAX_REGEX_INPUT_CHARS:
                    raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' exceeds {MAX_REGEX_INPUT_CHARS}-char pattern validation limit.")
                try:
                    validate_safe_regex(p_schema["pattern"])
                    matched = linear_regex_search(p_schema["pattern"], val)
                except (ValueError, ACTPError) as exc:
                    raise ACTPError("SCHEMA_VIOLATION", f"Invalid regex pattern in schema for '{tool_name}.{arg_name}'.") from exc
                if not matched:
                    raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' does not match required pattern.")
        elif et == "boolean":
            if not isinstance(val, bool):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires boolean.")
        elif et == "array":
            if not isinstance(val, list):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires array.")
            if "minItems" in p_schema and len(val) < p_schema["minItems"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' has fewer than minItems {p_schema['minItems']}.")
            if "maxItems" in p_schema and len(val) > p_schema["maxItems"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' exceeds maxItems {p_schema['maxItems']}.")
            if isinstance(p_schema.get("items"), dict):
                item_schema = p_schema["items"]
                for i_idx, item in enumerate(val):
                    validate_arg_against_schema(tool_name, f"{arg_name}[{i_idx}]", item, {f"{arg_name}[{i_idx}]": item_schema})
        elif et == "object":
            if not isinstance(val, dict):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires object.")
            validate_object_against_schema(tool_name, val, p_schema, prefix=arg_name)

    if isinstance(expected_t, list):
        matched_any = False
        last_err: Optional[ACTPError] = None
        for et in expected_t:
            try:
                _validate_single_type(et)
                matched_any = True
                break
            except ACTPError as exc:
                last_err = exc
        if not matched_any:
            raise last_err or ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' does not match union type {expected_t}.")
    elif isinstance(expected_t, str):
        _validate_single_type(expected_t)
    else:
        # Type-less JSON Schema: enforce applicable constraints based on runtime value type
        if isinstance(val, bool):
            pass
        elif isinstance(val, int):
            _validate_single_type("integer")
        elif isinstance(val, float):
            _validate_single_type("number")
        elif isinstance(val, str):
            _validate_single_type("string")
        elif isinstance(val, list):
            _validate_single_type("array")
        elif isinstance(val, dict):
            _validate_single_type("object")
