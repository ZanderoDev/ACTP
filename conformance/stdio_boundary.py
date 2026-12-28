"""Real native gateway and fixture processes. No external servers."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

app = sys.argv[1]
peer = """
import json, sys
from pathlib import Path
for line in sys.stdin:
    req=json.loads(line)
    if "id" not in req:
        continue
    mode=Path(sys.argv[1]).read_text()
    result={}
    if mode=="fail":
        sys.exit(1)
    if req["method"]=="tools/list":
        print(json.dumps(dict(jsonrpc="2.0",method="notifications/message",params={"data":"ready"})))
        if mode=="pages":
            if req["params"].get("cursor")=="next":
                result={"tools":[{"name":"getB"}]}
            else:
                result={"tools":[{"name":"getA"}],"nextCursor":"next"}
        else:
            result={"tools":[] if mode=="empty" else [{"name":mode}]}
    print(json.dumps(dict(jsonrpc="2.0",id=req["id"],result=result)),flush=True)
"""


def cli(*args, status=0):
    proc = subprocess.run([app, "--home", home, *args], capture_output=True, timeout=20)
    assert proc.returncode == status, (proc.stdout, proc.stderr)
    return json.loads(proc.stdout)


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp)
    data = b'\xff\n{"jsonrpc":"2.0","method":"ping","id":5}\n'
    bad, good = map(json.loads, subprocess.check_output(
        [app, "--home", home, "serve", "--stdio"], input=data).splitlines())
    assert bad["error"]["code"] == -32700 and good["id"] == 5
    for sub in ("tokens", "approvals"):
        subprocess.check_output([app, "--home", home/sub, sub])
        assert not (home/sub).exists()

    for ns, mode, count in (("empty","empty",0), ("demo","pages",2),
                            ("a","getOld",1), ("b","getOld",1)):
        (home/ns).write_text(mode)
        reply = cli("bind", "--name", ns, "--", sys.executable, "-c", peer, home/ns)
        assert reply["tool_count"] == count
    assert cli("sync")["revision"] == reply["revision"]
    (home/"a").write_text("fail")
    (home/"b").write_text("getNew")
    report = cli("sync", status=1)
    assert report["failed"][0]["namespace"] == "a"
    assert next(x for x in report["synced"] if x["namespace"]=="b")["diff"]["added"] == 1
    assert "a.getOld" in json.dumps(cli("list"))
    for args, code in [(["sync","--name","a"],"SYNC_FAILED"),
                       (["sync","--name","missing"],"NAMESPACE_NOT_FOUND"),
                       (["skillforge","generate","--namespace","missing","--output",home],"NAMESPACE_NOT_FOUND")]:
        assert cli(*args,status=1)["code"] == code

    import os
    os.environ["HOME"] = tmp
    for client, filename in (("codex",".codex/config.toml"), ("claude",".claude.json"),
                             ("hermes",".hermes/config.yaml")):
        path = home/filename
        for _ in range(2):
            report = cli("install",client,"--apply")
            assert Path(report["target_path"]) == path.resolve()
            assert path.read_text().count("Bearer actp_gw_") == 1
    assert "actp" in json.loads((home/".claude.json").read_text())["mcpServers"]
    for client, section in (("vscode","servers"),("claude","mcpServers")):
        path = home/(client+".json")
        before = {section:{"calendar":{"url":"local"}},"inputs":["existing"]}
        path.write_text(json.dumps(before))
        cli("install",client,"--output",path,"--apply")
        after = json.loads(path.read_text())
        after[section].pop("actp")
        assert after == before
    for client, suffix, before in (
            ("hermes","yaml","# user\nmcp_servers:\n  other:\n    command: demo\n"),
            ("codex","toml",'# user settings\n[mcp_servers.other]\nurl = "http://localhost"\n')):
        path=home/("config."+suffix)
        path.write_text(before)
        for _ in range(2):
            cli("install",client,"--output",path,"--apply")
            text=path.read_text()
            assert text.count("Bearer actp_gw_")==1
            if client=="codex":
                import tomllib
                assert text.startswith(before)
                assert set(tomllib.loads(text)["mcp_servers"])=={"actp","other"}
            else:
                assert text.startswith("# user") and "    command: demo\n" in text
                assert "    headers:" in text
    path.write_text("[mcp_servers.actp]\ncustom = true\n")
    cli("install","codex","--output",path,"--apply",status=1)
    assert "custom = true" in path.read_text()

    bad, good = map(json.loads, subprocess.check_output(
        [app, "--home", home/"nested", "stdio"],
        input=b"["*5000 + b"]"*5000 + b'\n{"plan":"return 1"}\n').splitlines())
    assert bad["code"] == "INVALID_JSON" and good["ok"], (bad,good)
