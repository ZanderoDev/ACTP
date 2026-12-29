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


def run(plan, scope="default"):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "actp.run", "arguments": {"plan": plan, "session_handle": scope}}}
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
    saved = run("return {'secret_items':[1,2,3]}", "s_persist")
    recover = "return cap('" + saved["cap"] + "')"
    assert run(recover, "s_persist")["val"] == {"secret_items": [1, 2, 3]}
    assert not run(recover)["ok"]
    cli("unbind", "demo")
    registry = GatewayRegistry(home)
    assert registry.current_revision() == 2 and registry.list_tools() == []
    registry.close()

    # Cross-runtime decisions and journal owner liveness.
    registry = GatewayRegistry(home)
    fields = dict(principal_id="p", session_id="s", source_id="source",
                  tool_name="demo.commit", canonical_args={},
                  schema_fingerprint="f", policy_revision="r")
    aid = registry.create_approval(**fields)
    assert cli("approve", aid)["ok"]
    assert registry.get_approval(aid)["status"] == "APPROVED"
    _, jid = registry.claim_approved_for_execution(**fields)
    assert cli("approvals", "list")["approvals"][0]["status"] == "EXECUTING"
    assert "executing=1" in str(cli("doctor"))
    registry._conn.execute("UPDATE execution_journal SET owner_pid=NULL, started_at=0 WHERE journal_id=?", (jid,))
    assert cli("approvals", "list")["approvals"][0]["status"] == "UNKNOWN"
    assert registry.get_approval(aid)["status"] == "UNKNOWN"
    assert "unknown_executions=1" in str(cli("doctor"))
    registry.close()

    script = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from src.gateway.registry import GatewayRegistry
reg = GatewayRegistry(Path(sys.argv[2]))
fields = dict(principal_id="p",session_id="s",source_id="src",tool_name="demo.commit",
              canonical_args={},schema_fingerprint="fp",policy_revision="rev")
aid = reg.create_approval(**fields)
reg.approve(aid)
assert reg.claim_approved_for_execution(**fields)
os._exit(0)
"""
    subprocess.run([sys.executable, "-I", "-c", script, str(Path(sys.argv[2]).resolve()), str(home)], check=True)
    assert len(cli("approvals", "list", "--status", "UNKNOWN")["approvals"]) == 2

    import sqlite3
    registry = GatewayRegistry(home)
    fields.update(mode="native", ttl_sec=30, tool_name="demo.publish")
    aid = registry.create_approval(**fields)
    assert registry.approve(aid)[0]
    assert registry.reserve_native(aid)
    registry._conn.execute("UPDATE approvals SET reserved_at=reserved_at-40, expires_at=expires_at-40 WHERE approval_id=?", (aid,))
    assert len(cli("approvals","list","--status","APPROVED")["approvals"]) == 1
    registry._conn.execute("UPDATE approvals SET reserved_at=reserved_at-90 WHERE approval_id=?", (aid,))
    assert len(cli("approvals","list","--status","UNKNOWN")["approvals"]) == 3
    fields.update(tool_name="demo.send")
    legacy = registry.create_approval(**fields)
    assert registry.approve(legacy)[0]
    registry.close()
    with sqlite3.connect(home/"registry.db") as sql:
        names = [row[1] for row in sql.execute("PRAGMA table_info(approvals)")
                 if row[1] not in ("mode","reservation","reserved_at")]
        sql.execute("CREATE TABLE old_queue AS SELECT "+",".join(names)+" FROM approvals")
        sql.execute("DROP TABLE approvals")
        sql.execute("ALTER TABLE old_queue RENAME TO approvals")
    sql.close()
    assert cli("approvals","list","--status","REJECTED")["approvals"][0]["approval_id"] == legacy

with tempfile.TemporaryDirectory() as directory:
    home = Path(directory)
    registry = GatewayRegistry(home)
    registry.upsert_source_and_tools(name="my-server", transport="http",
                                     endpoint_url="http://localhost", command=None, tools=[])
    (home/"policies.toml").write_text('[namespaces.my-server]\nallowed_principals=[]')
    assert cli("unbind","my-server")["ok"]
    assert registry.get_source_by_name("my-server") is None
    registry.close()
