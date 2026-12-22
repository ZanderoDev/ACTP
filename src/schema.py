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


# Bounded JSON Schema subset (draft-07, 2019-09 and 2020-12). Never fetch remote references or run
# an untrusted backtracking regex. Unsupported assertions fail at registration.
_SCHEMA_MAPS = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
_SCHEMA_LISTS = {"anyOf", "oneOf", "allOf", "prefixItems"}
_SCHEMA_CHILDREN = {"items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames"}
_SCHEMA_UNSUPPORTED = {"unevaluatedProperties", "unevaluatedItems",
                       "$dynamicRef", "$recursiveRef", "$dynamicAnchor", "$recursiveAnchor", "$anchor", "id", "$vocabulary"}
_SCHEMA_TYPES = {"string", "integer", "number", "boolean", "object", "array", "null"}
_SCHEMA_LIMIT = 4096
_DRAFT_7 = {"http://json-schema.org/draft-07/schema#", "http://json-schema.org/draft-07/schema",
            "https://json-schema.org/draft-07/schema#", "https://json-schema.org/draft-07/schema"}
_DRAFT_2020 = {"https://json-schema.org/draft/2020-12/schema", "https://json-schema.org/draft/2020-12/schema#"}
_DRAFT_2019 = {"https://json-schema.org/draft/2019-09/schema", "https://json-schema.org/draft/2019-09/schema#"}


def _schema_dialect(schema):
    uri = schema.get("$schema") if isinstance(schema, dict) else None
    if isinstance(uri, str):
        if uri in _DRAFT_7:
            return 7
        if uri in _DRAFT_2019:
            return 2019
    return 2020


def _schema_error(message):
    return ACTPError("SCHEMA_VIOLATION", message)


def _normalize_prop_schema(raw_prop: Any, _depth: int = 0, _budget=None, _dialect=None) -> Any:
    if _budget is None:
        _budget = [_SCHEMA_LIMIT]
    _budget[0] -= 1
    if _depth > 32 or _budget[0] < 0:
        raise _schema_error("Schema complexity limit exceeded.")
    if isinstance(raw_prop, bool):
        return raw_prop
    if not isinstance(raw_prop, dict):
        raise _schema_error("Malformed property schema.")
    out = {}
    if _dialect is None:
        _dialect = _schema_dialect(raw_prop)
    def child(v):
        return _normalize_prop_schema(v, _depth + 1, _budget, _dialect)
    def strings(v):
        return isinstance(v, list) and all(isinstance(x, str) for x in v) and len(set(v)) == len(v)
    for k, v in raw_prop.items():
        valid = True
        if k in _SCHEMA_UNSUPPORTED:
            raise _schema_error(f"Unsupported schema constraint {k}.")
        if k == "$schema":
            valid = _depth == 0 and isinstance(v, str) and v in (_DRAFT_7 | _DRAFT_2019 | _DRAFT_2020)
        elif k == "$id":
            # A root identifier is metadata here; nested resource scopes are unsupported.
            valid = _depth == 0 and isinstance(v, str) and "#" not in v
        elif k == "items" and isinstance(v, list):
            valid = _dialect != 2020 and bool(v)
            if valid:
                v = [child(sub) for sub in v]
        elif k == "additionalItems":
            valid = _dialect != 2020
            if valid:
                v = child(v)
        elif k == "dependencies":
            valid = _dialect != 2020 and isinstance(v, dict) and all(isinstance(x, str) for x in v)
            if valid:
                v = {name: sub if strings(sub) else child(sub) for name, sub in v.items()}
        elif (_dialect != 2020 and k == "prefixItems") or (_dialect == 7 and k in {"dependentRequired", "dependentSchemas", "minContains", "maxContains"}):
            valid = False
        elif k == "$ref":
            valid = isinstance(v, str) and (v == "#" or v.startswith("#/")) and "%" not in v
        elif k in _SCHEMA_MAPS:
            valid = isinstance(v, dict) and all(isinstance(x, str) for x in v)
            if valid:
                v = {name: child(sub) for name, sub in v.items()}
                if k == "patternProperties":
                    for pattern in v:
                        _check_schema_regex(pattern)
        elif k in _SCHEMA_LISTS:
            valid = isinstance(v, list) and bool(v)
            if valid:
                v = [child(sub) for sub in v]
        elif k in _SCHEMA_CHILDREN:
            v = child(v)
        elif k == "dependentRequired":
            valid = isinstance(v, dict) and all(isinstance(x, str) and strings(y) for x, y in v.items())
        elif k == "required":
            valid = strings(v)
        elif k == "type":
            valid = (isinstance(v, str) and v in _SCHEMA_TYPES) or (strings(v) and bool(v) and set(v) <= _SCHEMA_TYPES)
        elif k == "enum":
            valid = isinstance(v, list) and bool(v)
        elif k in {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"}:
            valid = type(v) in (int, float) and (type(v) is int or math.isfinite(v)) and (k != "multipleOf" or v > 0)
        elif k in {"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "minContains", "maxContains"}:
            valid = type(v) is int and v >= 0
        elif k == "uniqueItems":
            valid = isinstance(v, bool)
        elif k == "pattern":
            valid = isinstance(v, str)
            if valid:
                _check_schema_regex(v)
        if not valid:
            raise _schema_error(f"Malformed or unsupported schema constraint {k}.")
        out[k] = v
    return out


def _check_schema_regex(pattern):
    try:
        validate_safe_regex(pattern)
    except (ValueError, ACTPError) as exc:
        raise _schema_error("Invalid or unsupported schema regex.") from exc


def _schema_nodes(schema, path=()):
    yield path, schema
    if isinstance(schema, bool):
        return
    for key in _SCHEMA_MAPS:
        for name, sub in schema.get(key, {}).items():
            yield from _schema_nodes(sub, path + (key, name))
    for key in _SCHEMA_LISTS:
        for i, sub in enumerate(schema.get(key, [])):
            yield from _schema_nodes(sub, path + (key, str(i)))
    for key in _SCHEMA_CHILDREN | {"additionalItems"}:
        if key in schema:
            value = schema[key]
            if key == "items" and isinstance(value, list):
                for i, sub in enumerate(value):
                    yield from _schema_nodes(sub, path + (key, str(i)))
            else:
                yield from _schema_nodes(value, path + (key,))
    for key, value in schema.get("dependencies", {}).items():
        if not isinstance(value, list):
            yield from _schema_nodes(value, path + ("dependencies", key))


def _ref_path(ref):
    if ref == "#":
        return ()
    parts = ref[2:].split("/")
    if any(re.search(r"~(?![01])", p) for p in parts):
        raise _schema_error("Invalid local schema pointer.")
    return tuple(p.replace("~1", "/").replace("~0", "~") for p in parts)


def _normalize_input_schema(raw_schema: Any) -> Dict[str, Any]:
    if not isinstance(raw_schema, dict):
        raise _schema_error("Expected an object schema.")
    _validate_tree(raw_schema)
    out = _normalize_prop_schema(raw_schema)
    kinds = out.get("type", "object")
    if not (_schema_dialect(out) == 7 and "$ref" in out) and "object" not in (kinds if isinstance(kinds, list) else [kinds]):
        raise _schema_error("Expected an object schema.")
    out.setdefault("properties", {})
    nodes = dict(_schema_nodes(out))
    for sub in nodes.values():
        if isinstance(sub, dict) and "$ref" in sub and _ref_path(sub["$ref"]) not in nodes:
            raise _schema_error("Unresolved local schema reference.")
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
    annotations: Dict[str, bool] = field(default_factory=dict, compare=False, repr=False)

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


class _Mismatch(Exception):
    """Ordinary instance mismatch; never catch validation budget/configuration errors as a branch miss."""


def _json_key(value, charge):
    # JSON equality: booleans are not numbers; objects ignore member order.
    charge()
    if isinstance(value, dict):
        return ("object", frozenset((k, _json_key(v, charge)) for k, v in value.items()))
    if isinstance(value, list):
        return ("array", tuple(_json_key(v, charge) for v in value))
    if isinstance(value, bool):
        return ("boolean", value)
    if type(value) in (int, float):
        return ("number", value)
    return (type(value).__name__, value)


class _SchemaValidation:
    def __init__(self, root):
        self.nodes = dict(_schema_nodes(root))
        self.dialect = _schema_dialect(root)
        self.remaining = 100000

    def charge(self, amount=1):
        self.remaining -= amount
        if self.remaining < 0:
            raise _schema_error("Schema validation work limit exceeded.")

    def matches(self, schema, value, depth):
        try:
            self.check(schema, value, depth)
            return True
        except _Mismatch:
            return False

    def regex(self, pattern, value):
        if len(value) > MAX_REGEX_INPUT_CHARS:
            raise _schema_error("Schema regex input limit exceeded.")
        self.charge(max(1, len(value)) * max(1, len(pattern)))
        try:
            return linear_regex_search(pattern, value)
        except (ValueError, ACTPError) as exc:
            raise _schema_error("Invalid or unsupported schema regex.") from exc

    def check(self, s, v, depth=0):
        self.charge()
        if depth > 128:
            raise _schema_error("Schema validation nesting limit exceeded.")
        if s is True:
            return
        if s is False:
            raise _Mismatch("Boolean schema forbids value.")
        def check(child, value=v):
            self.check(child, value, depth + 1)
        def matches(child, value=v):
            return self.matches(child, value, depth + 1)
        def require(ok, message):
            if not ok:
                raise _Mismatch(message)
        if "$ref" in s:
            target = self.nodes.get(_ref_path(s["$ref"]))
            if target is None:
                raise _schema_error("Unresolved local schema reference.")
            check(target)
            if self.dialect == 7:
                return  # draft-07 reference siblings are annotations, not assertions.
        if "type" in s:
            kinds = s["type"] if isinstance(s["type"], list) else [s["type"]]
            actual = ("null" if v is None else "boolean" if isinstance(v, bool) else
                      "integer" if type(v) is int else "number" if type(v) is float else
                      "string" if isinstance(v, str) else "array" if isinstance(v, list) else
                      "object" if isinstance(v, dict) else None)
            require(actual in kinds or (actual == "integer" and "number" in kinds), "Invalid type.")
        if "const" in s:
            require(_json_key(v, self.charge) == _json_key(s["const"], self.charge), "Value differs from const.")
        if "enum" in s:
            self.charge(len(s["enum"]))
            actual = _json_key(v, self.charge)
            require(any(actual == _json_key(x, self.charge) for x in s["enum"]), "Invalid enum value.")
        for child in s.get("allOf", []):
            check(child)
        if "anyOf" in s:
            require(any(matches(child) for child in s["anyOf"]), "No anyOf branch matches.")
        if "oneOf" in s:
            require(sum(matches(child) for child in s["oneOf"]) == 1, "Expected exactly one oneOf match.")
        if "not" in s:
            require(not matches(s["not"]), "Value matches forbidden schema.")
        if "if" in s:
            branch = "then" if matches(s["if"]) else "else"
            if branch in s:
                check(s[branch])
        if type(v) in (int, float):
            for key, op in (("minimum", lambda x: v >= x), ("maximum", lambda x: v <= x),
                            ("exclusiveMinimum", lambda x: v > x), ("exclusiveMaximum", lambda x: v < x)):
                if key in s:
                    require(op(s[key]), f"Value violates {key}.")
            if "multipleOf" in s:
                from fractions import Fraction
                require((Fraction(str(v)) / Fraction(str(s["multipleOf"]))).denominator == 1, "Value violates multipleOf.")
        if isinstance(v, str):
            require(len(v) >= s.get("minLength", 0) and len(v) <= s.get("maxLength", len(v)), "Invalid string length.")
            if "pattern" in s:
                require(self.regex(s["pattern"], v), "Value does not match pattern.")
        if isinstance(v, list):
            self.charge(len(v))
            require(s.get("minItems", 0) <= len(v) <= s.get("maxItems", len(v)), "Invalid array length.")
            if s.get("uniqueItems"):
                require(len({_json_key(x, self.charge) for x in v}) == len(v), "Array items are not unique.")
            items = s.get("items", True)
            prefix = items if isinstance(items, list) else s.get("prefixItems", [])
            rest = s.get("additionalItems", True) if isinstance(items, list) else items
            for i, item in enumerate(v):
                check(prefix[i] if i < len(prefix) else rest, item)
            if "contains" in s:
                count = sum(matches(s["contains"], item) for item in v)
                require(s.get("minContains", 1) <= count <= s.get("maxContains", len(v)), "Array violates contains.")
        if isinstance(v, dict):
            self.charge(len(v))
            require(s.get("minProperties", 0) <= len(v) <= s.get("maxProperties", len(v)), "Invalid property count.")
            require(set(s.get("required", [])) <= v.keys(), "Missing required args.")
            props = s.get("properties", {})
            for k, item in v.items():
                covered = k in props
                if covered:
                    check(props[k], item)
                for pattern, child in s.get("patternProperties", {}).items():
                    if self.regex(pattern, k):
                        covered = True
                        check(child, item)
                if not covered and "additionalProperties" in s:
                    check(s["additionalProperties"], item)
                if "propertyNames" in s:
                    check(s["propertyNames"], k)
            for key, required in s.get("dependentRequired", {}).items():
                if key in v:
                    require(set(required) <= v.keys(), "Missing dependent required args.")
            for key, child in s.get("dependentSchemas", {}).items():
                if key in v:
                    check(child)
            for key, dependency in s.get("dependencies", {}).items():
                if key in v:
                    if isinstance(dependency, list):
                        require(set(dependency) <= v.keys(), "Missing dependent required args.")
                    else:
                        check(dependency)


def validate_object_against_schema(tool_name: str, obj: Dict[str, Any], schema: Dict[str, Any], prefix: str = "") -> None:
    if not isinstance(obj, dict) or not all(isinstance(k, str) for k in obj):
        raise _schema_error("Expected object with string keys.")
    _validate_tree(obj)
    schema = _normalize_input_schema(schema)
    try:
        _SchemaValidation(schema).check(schema, obj)
    except _Mismatch as exc:
        raise _schema_error(f"'{tool_name}' arguments: {exc}") from exc


def validate_arg_against_schema(tool_name: str, arg_name: str, val: Any, props: Dict[str, Any], *, root=None) -> None:
    if not isinstance(props, dict) or arg_name not in props:
        return
    _validate_tree(val)
    schema = _normalize_input_schema(root if root is not None else {"properties": props})
    if _schema_dialect(schema) == 7 and "$ref" in schema:
        return
    try:
        _SchemaValidation(schema).check(schema["properties"][arg_name], val)
    except _Mismatch as exc:
        raise _schema_error(f"'{tool_name}.{arg_name}': {exc}") from exc
