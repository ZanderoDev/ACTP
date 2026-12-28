"""Test-only client. Import the pinned reference checkout, never production modules."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(sys.argv[2]).resolve()))
from src import CASHeap, SQLiteCASBackend, CapabilityLabel, IntegrityLevel
from src.gateway.registry import GatewayRegistry
from src.gateway.binding import _classify_tools
from src.gateway.policies import load_policies
from src.gateway.crypto import KeyRing


def cli(*args, data=""):
    return json.loads(subprocess.check_output(
        [sys.argv[1], "--home", str(home), *args], input=data, text=True))


def run(plan):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "actp.run", "arguments": {"plan": plan}}}
    reply = cli("serve", "--stdio", "--principal", "alice", data=json.dumps(request)+"\n")
    return reply["result"]["structuredContent"]


with tempfile.TemporaryDirectory() as directory:
    home = Path(directory)
    (home / "policies.toml").write_text("[gateway]\ncas_mode='persistent'\n")
    policy = load_policies(home)
    registry = GatewayRegistry(home)
    tools = _classify_tools("demo", [{"name": "get-info"}, {"name": "get_info"}], policy)
    registry.upsert_source_and_tools(name="demo", transport="stdio", command=["fixture"],
                                     endpoint_url=None, tools=tools)
    registry.close()
    listing = json.dumps(cli("list"))
    for tool in tools:
        assert tool["tool_name"] in listing, listing
    sid = "alice:default"
    _, secret = KeyRing(home).derive_secret(gateway_id="local", principal_id="alice",
        session_id=sid, purpose="cas-session-ifc-v1:"+policy.policy_revision)
    db = SQLiteCASBackend(str(home/"cas.db"))
    heap = CASHeap(sid, secret, storage_backend=db)
    label = CapabilityLabel(IntegrityLevel.TRUSTED, frozenset(["alice"]), "fixture")
    cap = heap.put("café", label, "fixture").handle
    heap.close()
    db.close()
    result = run("return cap('"+cap+"')")
    assert result.get("val") == "café", result
    result = run("return 'from MoonBit'")
    db = SQLiteCASBackend(str(home/"cas.db"))
    heap = CASHeap(sid, secret, storage_backend=db)
    assert heap.read_value(result["cap"]) == "from MoonBit"
    heap.close()
    db.close()
    cli("unbind", "demo")
    registry = GatewayRegistry(home)
    assert registry.current_revision() == 2 and registry.list_tools() == []
    registry.close()
