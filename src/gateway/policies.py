"""Policy loader (`policies.toml`), validator, and deterministic policy revision hashing."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

from .crypto import DEFAULT_HOME_DIR, ensure_secure_dir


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
# Example tool override:
# [tools."computer.click"]
# risk_level = "HIGH_SINK"
"""


VALID_RISK_LEVELS = {"READ_ONLY", "LOW_WRITE", "HIGH_SINK"}
VALID_INTEGRITY_LEVELS = {"TRUSTED", "UNTRUSTED"}
VALID_CAS_MODES = {"ephemeral", "persistent"}


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Minimal stdlib TOML parser fallback for Python 3.10 environments."""
    root: Dict[str, Any] = {}
    current = root
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            header = line[1:-1].strip()
            parts: List[str] = []
            buf = ""
            in_q = False
            for ch in header:
                if ch == '"':
                    in_q = not in_q
                elif ch == "." and not in_q:
                    parts.append(buf.strip().strip('"'))
                    buf = ""
                else:
                    buf += ch
            if buf:
                parts.append(buf.strip().strip('"'))
            current = root
            for p in parts:
                current = current.setdefault(p, {})
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k = k.strip().strip('"')
            v = v.strip()
            if v.startswith('"') and v.endswith('"'):
                val: Any = v[1:-1]
            elif v.lower() == "true":
                val = True
            elif v.lower() == "false":
                val = False
            elif v.startswith("[") and v.endswith("]"):
                inner = v[1:-1].strip()
                val = [x.strip().strip('"') for x in inner.split(",") if x.strip()] if inner else []
            else:
                try:
                    val = int(v)
                except ValueError:
                    try:
                        val = float(v)
                    except ValueError:
                        val = v
            current[k] = val
    return root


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
            if isinstance(allowed, list) and allowed and principal_id not in allowed:
                return False
        return True


def ensure_default_policies(home_dir: Optional[Path] = None) -> Path:
    base = ensure_secure_dir(Path(home_dir) if home_dir else DEFAULT_HOME_DIR)
    path = base / "policies.toml"
    if not path.exists():
        path.write_text(DEFAULT_POLICIES_TOML, encoding="utf-8")
        if os.name == "posix":
            os.chmod(path, 0o600)
    return path


def load_policies(home_dir: Optional[Path] = None) -> PolicyConfig:
    path = ensure_default_policies(home_dir)
    raw = path.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(raw)
    else:
        data = _parse_toml_fallback(raw)

    gw = data.get("gateway", {})
    df = data.get("defaults", {})
    namespaces = data.get("namespaces", {})
    tools = data.get("tools", {})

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
            if "risk_level" in v and v["risk_level"] not in VALID_RISK_LEVELS:
                raise ValueError(f"Invalid risk_level in [{scope_name}.{k}]: {v['risk_level']}")

    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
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
