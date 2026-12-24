"""Policy loader (`policies.toml`), validator, and deterministic policy revision hashing."""

from __future__ import annotations

import keyword
import hashlib
import re
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib

from .crypto import DEFAULT_HOME_DIR, ensure_secure_dir, regular_state_file, read_state_text, secret_lock, atomic_write_secret


NAMESPACE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}")


def validate_namespace(name: str) -> str:
    if (not isinstance(name, str) or not NAMESPACE_RE.fullmatch(name)
            or keyword.iskeyword(name) or name.lower() == "actp"):
        raise ValueError(f"Invalid namespace {name!r}. Use 1–48 ASCII letters, digits or underscores, starting with a letter. Python keywords and actp are reserved.")
    return name


DEFAULT_POLICIES_TOML = """# ACTP Gateway Policies (policies.toml)
# Changes are validated on load and hashed into `policy_revision`.

[gateway]
host = "127.0.0.1"
port = 1400
cas_mode = "ephemeral"      # "ephemeral" | "persistent"
cas_ttl_sec = 3600
approval_ttl_sec = 300

[defaults]
mcp_default_risk = "HIGH_SINK"   # Fail-closed default when autogate is disabled
use_autogate = true
default_integrity = "UNTRUSTED"
egress_principal = "internal_ops"

# Example namespace override:
# [namespaces.computer]
# allowed_principals = ["hermes", "claude", "local_dev"]
#
# Limit which environment variables a stdio server receives (default: all of them).
# [namespaces.github]
# env_passthrough = ["GITHUB_TOKEN"]
#
# Example tool override:
# [tools."computer.click"]
# risk_level = "HIGH_SINK"
"""


# What a child process needs to start on Linux, macOS, Termux and Windows.
_BASE_ENV = (
    "HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER", "LANG", "LC_ALL", "TMPDIR",
    "PREFIX", "LD_LIBRARY_PATH", "LD_PRELOAD", "ANDROID_ROOT", "ANDROID_DATA",
    "APPDATA", "LOCALAPPDATA", "COMSPEC", "PATHEXT", "SYSTEMDRIVE", "SYSTEMROOT",
    "TEMP", "TMP", "USERNAME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "PROCESSOR_ARCHITECTURE",
)

VALID_RISK_LEVELS = {"READ_ONLY", "LOW_WRITE", "HIGH_SINK"}
VALID_INTEGRITY_LEVELS = {"TRUSTED", "UNTRUSTED"}
VALID_CAS_MODES = {"ephemeral", "persistent"}


@dataclass
class PolicyConfig:
    host: str = "127.0.0.1"
    port: int = 1400
    cas_mode: str = "ephemeral"
    cas_ttl_sec: int = 3600
    approval_ttl_sec: int = 300
    mcp_default_risk: str = "HIGH_SINK"
    use_autogate: bool = True
    default_integrity: str = "UNTRUSTED"
    egress_principal: str = "internal_ops"
    namespaces: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    tools: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    policy_revision: str = ""

    def effective_tool_risk(self, tool_name: str, inferred_risk: str) -> str:
        t_cfg = self.tools.get(tool_name, {})
        if "risk_level" in t_cfg:
            return str(t_cfg["risk_level"])
        ns = tool_name.split(".", 1)[0] if "." in tool_name else ""
        ns_cfg = self.namespaces.get(ns, {})
        if "risk_level" in ns_cfg:
            return str(ns_cfg["risk_level"])
        return inferred_risk

    def registry_risk(self, tool: Dict[str, Any]) -> str:
        base = (tool.get("inferred_risk") or "HIGH_SINK") if self.use_autogate else self.mcp_default_risk
        return self.effective_tool_risk(tool["tool_name"], base)

    def child_env(self, namespace: str) -> Optional[Dict[str, str]]:
        """Environment for a stdio upstream. None (inherit everything) unless env_passthrough is set."""
        extra = self.namespaces.get(namespace, {}).get("env_passthrough")
        if extra is None:
            return None
        fold = str.upper if os.name == "nt" else str
        keep = {fold(name) for name in (*_BASE_ENV, *extra)}
        return {key: value for key, value in os.environ.items() if fold(key) in keep}

    def effective_value_guards(self, tool_name: str) -> List[Dict[str, Any]]:
        t_cfg = self.tools.get(tool_name, {})
        raw = t_cfg.get("value_guards", [])
        if not isinstance(raw, list):
            return []
        return [g for g in raw if isinstance(g, dict)]

    def is_principal_allowed(self, principal_id: str, tool_name: str) -> bool:
        ns = tool_name.split(".", 1)[0] if "." in tool_name else ""
        for cfg in (self.namespaces.get(ns, {}), self.tools.get(tool_name, {})):
            denied = cfg.get("denied_principals")
            if isinstance(denied, list) and principal_id in denied:
                return False
            allowed = cfg.get("allowed_principals")
            if isinstance(allowed, list) and principal_id not in allowed:
                return False
        return True


def ensure_default_policies(home_dir: Optional[Path] = None) -> Path:
    base = ensure_secure_dir(Path(home_dir) if home_dir else DEFAULT_HOME_DIR)
    path = base / "policies.toml"
    if regular_state_file(path, optional=True) is None:
        with secret_lock(base / "policies.lock"):
            if regular_state_file(path, optional=True) is None:
                atomic_write_secret(path, DEFAULT_POLICIES_TOML.encode("utf-8"))
    return path


def load_policies(home_dir: Optional[Path] = None, *, initialize: bool = True) -> PolicyConfig:
    base = Path(home_dir) if home_dir else DEFAULT_HOME_DIR
    path = ensure_default_policies(base) if initialize else base / "policies.toml"
    raw, _ = read_state_text(path)
    data = tomllib.loads(raw)
    def reject_unknown(table, supported, section):
        unknown = set(table) - supported
        if unknown:
            raise ValueError(f"Unknown {section} settings: {sorted(unknown)}")

    reject_unknown(data, {"gateway", "defaults", "namespaces", "tools"}, "policy")
    gw = data.get("gateway", {})
    df = data.get("defaults", {})
    namespaces = data.get("namespaces", {})
    tools = data.get("tools", {})

    if not isinstance(gw, dict) or not isinstance(df, dict):
        raise ValueError("gateway and defaults must be tables")
    reject_unknown(gw, {"host", "port", "cas_mode", "cas_ttl_sec", "approval_ttl_sec"}, "gateway")
    reject_unknown(df, {"mcp_default_risk", "use_autogate", "default_integrity", "egress_principal"}, "defaults")
    for key in ("port", "cas_ttl_sec", "approval_ttl_sec"):
        if key in gw and (type(gw[key]) is not int or gw[key] <= 0):
            raise ValueError(f"gateway.{key} must be a positive integer")
    for key in ("approval_ttl_sec", "cas_ttl_sec"):
        if gw.get(key, 0) > 31536000:
            raise ValueError(f"{key} exceeds one year")
    if gw.get("port", 1400) > 65535:
        raise ValueError("gateway.port exceeds 65535")
    if not isinstance(df.get("use_autogate", True), bool):
        raise ValueError("defaults.use_autogate must be a boolean")

    cas_mode = str(gw.get("cas_mode", "ephemeral"))
    if cas_mode not in VALID_CAS_MODES:
        raise ValueError(f"Invalid gateway.cas_mode: {cas_mode}")

    mcp_default_risk = str(df.get("mcp_default_risk", "HIGH_SINK"))
    if mcp_default_risk not in VALID_RISK_LEVELS:
        raise ValueError(f"Invalid defaults.mcp_default_risk: {mcp_default_risk}")

    default_integrity = str(df.get("default_integrity", "UNTRUSTED"))
    if default_integrity not in VALID_INTEGRITY_LEVELS:
        raise ValueError(f"Invalid defaults.default_integrity: {default_integrity}")

    for scope_name, mapping in (("namespaces", namespaces), ("tools", tools)):
        if not isinstance(mapping, dict):
            raise ValueError(f"Policy section [{scope_name}] must be a table.")
        for k, v in mapping.items():
            if not isinstance(v, dict):
                raise ValueError(f"Policy [{scope_name}.{k}] must be a table.")
            validate_namespace(k.split(".", 1)[0])
            name_pattern = NAMESPACE_RE.pattern
            fields = {"allowed_principals", "denied_principals", "risk_level"}
            if scope_name == "tools":
                name_pattern += r"\.[a-zA-Z_][a-zA-Z0-9_]{0,63}"
                fields.add("value_guards")
            else:
                fields.add("env_passthrough")
            if not re.fullmatch(name_pattern, k):
                raise ValueError(f"Invalid {scope_name} key {k!r}. Quote qualified tool names.")
            reject_unknown(v, fields, f"{scope_name}.{k}")
            for field_name in ("allowed_principals", "denied_principals"):
                entries = v.get(field_name, [])
                if not isinstance(entries, list) or any(
                    not isinstance(x, str) or not x.strip() for x in entries
                ):
                    raise ValueError(f"{scope_name}.{k}.{field_name} must be a list of principal IDs")
            passthrough = v.get("env_passthrough", [])
            if not isinstance(passthrough, list) or any(
                not isinstance(x, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", x) for x in passthrough
            ):
                raise ValueError(f"{scope_name}.{k}.env_passthrough must be a list of variable names")
            if "risk_level" in v and (not isinstance(v["risk_level"], str) or v["risk_level"] not in VALID_RISK_LEVELS):
                raise ValueError(f"Invalid risk_level in [{scope_name}.{k}]: {v['risk_level']}")

    from ..schema import ValueGuard, ACTPError, _reject_float_value
    for key, table in (("host", gw), ("egress_principal", df)):
        if key in table and (not isinstance(table[key], str) or not table[key].strip()):
            raise ValueError(f"Invalid {key}")
    try:
        for cfg in tools.values():
            guards = cfg.get("value_guards", [])
            if not isinstance(guards, list):
                raise ValueError("value_guards must be an array of tables")
            for item in guards:
                if not isinstance(item, dict) or ("value" in item) == ("ref" in item):
                    raise ValueError("Specify exactly one guard value or reference")
                guard = ValueGuard(**item)
                if guard.ref is None and (
                        (guard.op in ("<", ">", "<=", ">=") and type(guard.value) is not int)
                        or (guard.op == "startswith" and not isinstance(guard.value, str))
                        or (guard.op == "in" and not isinstance(guard.value, list))):
                    raise ValueError("Wrong static guard operand type")
                if guard.ref_key is not None and (not guard.ref or not isinstance(guard.ref_key, str)):
                    raise ValueError("Invalid guard ref_key")
                _reject_float_value(guard.value, "policy")
                if guard.ref is not None and (not isinstance(guard.ref, str) or not guard.ref):
                    raise ValueError("Invalid guard reference")
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ACTPError) as exc:
        raise ValueError("Invalid policy value or guard") from exc
    policy_rev = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    return PolicyConfig(
        host=str(gw.get("host", "127.0.0.1")),
        port=int(gw.get("port", 1400)),
        cas_mode=cas_mode,
        cas_ttl_sec=int(gw.get("cas_ttl_sec", 3600)),
        approval_ttl_sec=int(gw.get("approval_ttl_sec", 300)),
        mcp_default_risk=mcp_default_risk,
        use_autogate=bool(df.get("use_autogate", True)),
        default_integrity=default_integrity,
        egress_principal=str(df.get("egress_principal", "internal_ops")),
        namespaces=dict(namespaces),
        tools=dict(tools),
        policy_revision=policy_rev,
    )
