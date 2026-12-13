"""ACTP - Algebraic Capability Transport Protocol."""

from importlib.metadata import PackageNotFoundError, version as _pkg_version

try:
    __version__ = _pkg_version("actp")
except PackageNotFoundError:
    __version__ = "1.2.0a1"

from .planning import PlanOptions
from .actp_core import (
    ACTPBroker,
    ACTPCompiler,
    ACTPError,
    BrokerCredentialVault,
    CASHeap,
    CapabilityLabel,
    DirectVaultedDriver,
    IndexedView,
    IntegrityLevel,
    LinearRegexEngine,
    MCPStatelessHTTPAdapter,
    MCPStdioAdapter,
    PUBLIC_READERS,
    RiskLevel,
    SQLiteCASBackend,
    ToolSpec,
    ValueGuard,
    estimate_bpe_approx,
    estimate_tokens,
    validate_safe_regex,
)
from .actp_extensions import (
    ACTPSGIEIndex,
    autogate_infer_policy,
    canonicalize_text,
    tiered_q_extract,
)
from . import gateway

__all__ = [
    "__version__",
    "ACTPBroker",
    "PlanOptions",
    "ACTPCompiler",
    "ACTPError",
    "ACTPSGIEIndex",
    "BrokerCredentialVault",
    "CASHeap",
    "CapabilityLabel",
    "DirectVaultedDriver",
    "IndexedView",
    "IntegrityLevel",
    "LinearRegexEngine",
    "MCPStatelessHTTPAdapter",
    "MCPStdioAdapter",
    "PUBLIC_READERS",
    "RiskLevel",
    "SQLiteCASBackend",
    "ToolSpec",
    "ValueGuard",
    "autogate_infer_policy",
    "canonicalize_text",
    "estimate_bpe_approx",
    "estimate_tokens",
    "gateway",
    "tiered_q_extract",
    "validate_safe_regex",
]
