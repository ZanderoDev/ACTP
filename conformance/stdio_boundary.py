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
        if mode=="aliases":
            result={"tools":[{"name":v} for v in ("get-docs","get_docs","get.docs")]}
        elif mode=="pages":
            if req["params"].get("cursor")=="next":
                result={"tools":[{"name":"getB"}]}
            else:
                result={"tools":[{"name":"getA"}],"nextCursor":"next"}
        else:
            result={"tools":[] if mode=="empty" else [{"name":mode}]}
    if req["method"]=="tools/call":
        print(json.dumps(dict(jsonrpc="2.0",id=req["id"],method="ping")),flush=True)
        answer=json.loads(sys.stdin.readline())
        assert answer["result"]=={} and answer["id"]==req["id"]
        Path(sys.argv[1]+".log").write_text(req["params"]["name"])
        result={"content":[{"type":"text","text":"ok"}]}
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

    home = home/"alias"
    home.mkdir(mode=0o700)
    (home/"fixture").write_text("aliases")
    (home/"policies.toml").write_text('[defaults]\nuse_autogate=false\nmcp_default_risk="READ_ONLY"\n')
    bound = cli("bind","--name","demo","--",sys.executable,"-c",peer,home/"fixture")
    import sqlite3
    with sqlite3.connect(home/"registry.db") as db:
        names = dict(db.execute("select raw_name,tool_name from tools"))
    assert len(set(names.values()))==3 and names["get_docs"]=="demo.get_docs"
    gw=subprocess.Popen([app,"--home",home,"serve","--stdio"],stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,text=True)
    try:
        def rpc(method,params=None):
            req={"jsonrpc":"2.0","id":1,"method":method}
            if params is not None:
                req["params"]=params
            gw.stdin.write(json.dumps(req)+"\n")
            gw.stdin.flush()
            response=json.loads(gw.stdout.readline())
            assert "result" in response,response
            return response["result"]

        def run(plan):
            result=rpc("tools/call",{"name":"actp.run","arguments":{"plan":plan}})
            assert not result["isError"],result
            return result["structuredContent"]

        assert "2026-07-28" in rpc("server/discover")["supportedVersions"]
        assert [t["name"] for t in rpc("tools/list")["tools"]]==["actp.find","actp.run"]
        assert run("return 42")["reg"]=="$0"
        assert cli("sync")["revision"]==bound["revision"]
        assert run('return cap("$0")')["val"]==42
        assert run("return "+names["get-docs"]+"()")["ok"]
        assert (home/"fixture.log").read_text()=="get-docs"
    finally:
        gw.stdin.close()
        assert gw.wait(timeout=5)==0

    target=home/"ordinary"
    target.write_text("unchanged")
    folder=home/"skills/actp-demo"
    folder.mkdir(parents=True)
    (folder/"SKILL.md").symlink_to(target)
    cli("skillforge","generate","--output",folder.parent,"--yes",status=1)
    assert target.read_text()=="unchanged"
    broken=home/"broken"
    broken.symlink_to(home/"missing")
    for action in ("generate","bootstrap"):
        cli("skillforge",action,"--output",broken,status=1)
        assert broken.is_symlink()
    target=home/"new/ACTP.md"
    cli("--no-color","skillforge","bootstrap","--output",target,"--gateway-url","http://localhost:3456")
    assert "http://localhost:3456" in target.read_text()
    cli("serve","--host","0.0.0.0",status=1)
    cli("serve","--port","70000",status=1)
    for args in [
            ["bind","http://localhost","--name","demo","--","child"],
            ["bind","file:///etc/passwd","--name","bad_scheme"],
            ["bind","--name","bad_stdio","--","/nonexistent_actp_bin","--flag"]]:
        assert cli(*args,status=1)["code"]=="BIND_FAILED"
