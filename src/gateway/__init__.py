"""ACTP Gateway vNext - Universal Binding, Dual-Era MCP Server, Auth, Registry, and SkillForge."""

from .crypto import KeyRing, hkdf_sha256
from .auth import PrincipalContext, TokenManager, validate_host_header, validate_origin_header, redact_sensitive
from .policies import PolicyConfig, load_policies, ensure_default_policies
from .registry import GatewayRegistry
from .binding import UpstreamBinder
from .mcp_server import ACTPGatewayEngine, ACTPHTTPGateway, serve_stdio_mcp
from .skillforge import generate_actp_md, generate_namespace_skill, sync_skills
from .installers import generate_client_config, install_client
from .doctor import run_doctor

__all__ = [
    "KeyRing",
    "hkdf_sha256",
    "PrincipalContext",
    "TokenManager",
    "validate_host_header",
    "validate_origin_header",
    "redact_sensitive",
    "PolicyConfig",
    "load_policies",
    "ensure_default_policies",
    "GatewayRegistry",
    "UpstreamBinder",
    "ACTPGatewayEngine",
    "ACTPHTTPGateway",
    "serve_stdio_mcp",
    "generate_actp_md",
    "generate_namespace_skill",
    "sync_skills",
    "generate_client_config",
    "install_client",
    "run_doctor",
]
