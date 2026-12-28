"""Run a native gateway with a real local MCP peer and an independent CLI."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

calls=[]
schema={"type":"object","properties":{"n":{"type":"integer","minimum":1}},
        "required":["n"],"additionalProperties":False}
tools=[{"name":"getCount","inputSchema":schema},{"name":"commit","inputSchema":schema}]


class Peer(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def do_POST(self):
        req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        params=req["params"]
        if req["method"]=="tools/list":
            result={"tools":tools}
        else:
            assert req["method"]=="tools/call"
            calls.append((params["name"],params["arguments"]))
            result={"content":[{"type":"text","text":"ok"}],"structuredContent":params["arguments"]}
        body=json.dumps(dict(jsonrpc="2.0",id=req["id"],result=result)).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with tempfile.TemporaryDirectory() as tmp,ThreadingHTTPServer(("127.0.0.1",0),Peer) as upstream:
    home=Path(tmp)
    threading.Thread(target=upstream.serve_forever,daemon=True).start()
    url=f"http://127.0.0.1:{upstream.server_port}/mcp"
    cmd=[sys.argv[1],"--home",home]
    def cli(*args):
        proc=subprocess.run([*cmd,*args],capture_output=True,timeout=15)
        assert proc.returncode==0,(args,proc.stdout,proc.stderr)
        return json.loads(proc.stdout)
    config=home/"policies.toml"
    policy='[tools."demo.commit"]\nrisk_level="HIGH_SINK"\n[tools."demo.getCount"]\nrisk_level="READ_ONLY"\n'
    config.write_text(policy)
    assert cli("bind",url,"--name","demo")["namespace"]=="demo"
    assert cli("bind","--name","other",url)["namespace"]=="other"
    cli("skillforge","generate","--output",home/"skills","--yes")
    cli("sync")
    assert [r["status"] for r in cli("skillforge","generate","--output",home/"skills")["skills"]]==["unchanged"]*2
    token=cli("tokens","create","--harness","test","--principal","alice")["bearer_token"]
    server=subprocess.Popen([*cmd,"serve","--port","0"],stderr=subprocess.PIPE,text=True)
    try:
        address=server.stderr.readline().strip().split("http://")[-1]
        def rpc(name,args,status=200):
            conn=http.client.HTTPConnection(address,timeout=8)
            try:
                path="/mcp" if name.startswith("actp.") else "/mcp/compat"
                body=json.dumps(dict(jsonrpc="2.0",id=1,method="tools/call",params=dict(name=name,arguments=args)))
                conn.request("POST",path,body,{"Authorization":"Bearer "+token,"MCP-Protocol-Version":"2026-07-28"})
                response=conn.getresponse()
                raw=response.read()
                assert response.status==status,(response.status,raw)
                return json.loads(raw)["result"] if status==200 else None
            finally:
                conn.close()
        def run(plan,**kwargs):
            return rpc("actp.run",dict(plan=plan,**kwargs))["structuredContent"]
        catalog=rpc("actp.find",{"namespace":"demo"})["structuredContent"]
        assert list(catalog["ns"])==["demo"] and catalog["n"]==2
        for args in ({},{"n":True},{"n":0},{"n":2,"extra":1}):
            assert "SCHEMA_VIOLATION" in str(rpc("demo.getCount",args))
        assert not calls
        assert not rpc("demo.getCount",{"n":2})["isError"]
        assert calls.pop()==("getCount",{"n":2})
        config.write_text(policy+'[[tools."demo.getCount".value_guards]]\narg="n"\nop="<="\nvalue=2')
        assert "VALUE_GUARD_VIOLATION" in str(rpc("demo.getCount",{"n":3}))
        assert run("return demo.getCount(n=3)")["code"]=="VALUE_GUARD_VIOLATION"
        assert not calls
        assert not rpc("demo.getCount",{"n":2})["isError"]
        assert calls.pop()==("getCount",{"n":2})
        assert run("return demo.getCount(n=2)")["ok"]
        assert calls.pop()==("getCount",{"n":2})
        config.write_text(policy+'allowed_principals=[]')
        assert "FORBIDDEN" in str(rpc("demo.getCount",{"n":2}))
        assert not run("return demo.getCount(n=2)")["ok"]
        assert not calls
        config.write_text("[tool]")
        rpc("actp.run",{"plan":"return demo.getCount(n=2)"},503)
        config.unlink()
        rpc("demo.getCount",{"n":2},503)
        assert not config.exists() and not calls
        config.write_text(policy)
        rpc("actp.find",{"query":"demo.commit","detail":"full"})
        plan="return demo.commit(n=2)"
        pending=run(plan)
        assert pending["code"]=="APPROVAL_REQUIRED" and not calls,pending
        aid=pending["approval_id"]
        cli("approve",aid)
        retry=run(plan)
        assert retry["approval_id"]==aid and "approval_id" in retry["hint"]
        assert len(cli("approvals","list")["approvals"])==1
        assert rpc("actp.run",{"plan":"return 1","session_handle":"a"*65})["isError"]
        result=run(plan,approval_id=aid)
        assert result["ok"],result
        assert calls==[("commit",{"n":2})]
        assert run(plan,approval_id=aid)["code"]=="INVALID_APPROVAL"
        assert len(calls)==1
        calls.clear()
        dynamic="n = 1; return demo.commit(n=n)"
        aid=run(dynamic)["approval_id"]
        cli("approve",aid)
        assert run(dynamic)["code"]=="APPROVAL_REQUIRED" and not calls
        assert run(dynamic,approval_id=aid)["ok"]
        assert calls==[("commit",{"n":1})]
        calls.clear()
        ids=[run(f"return demo.commit(n={n})")["approval_id"] for n in (3,4)]
        for key in ids:
            cli("approve",key)
        assert not run("v=demo.commit(n=3); return demo.commit(n=4)",approval_id=ids[0])["ok"]
        assert not calls
        assert len([a for a in cli("approvals","list")["approvals"] if a["status"]=="APPROVED"])==2
        other=rpc("demo.commit",{"n":3})["structuredContent"]
        assert other["approval_id"] not in ids and not calls
        cli("approve",other["approval_id"])
        assert run("return demo.commit(n=3)",approval_id=other["approval_id"])["code"]=="INVALID_APPROVAL"
        assert run("return demo.commit(n=3)",approval_id=ids[0])["ok"]
        assert not rpc("demo.commit",{"n":3})["isError"]
        assert len(calls)==2
        cli("unbind","demo")
        assert any(a["status"]=="REJECTED" for a in cli("approvals","list")["approvals"])
        assert run("return demo.commit(n=4)",approval_id=ids[1])["code"]=="INVALID_APPROVAL"
        assert len(calls)==2
        # Rebind the same endpoint, preserving unaffected tools and sessions.
        calls.clear()
        cli("bind",url,"--name","demo")
        cli("unbind","other")
        pending=run("return demo.commit(n=5)")
        aid=pending["approval_id"]
        cli("approve",aid)
        for _ in range(4):
            assert run("return 1",approval_id=aid)["code"]=="INVALID_APPROVAL"
        assert not calls
        assert run("return demo.commit(n=5)",approval_id=aid)["ok"]
        assert calls.pop()==("commit",{"n":5})
        tools[:]=[{"name":"delete_db"},{"name":"delete_note"},{"name":"create_note"}]
        config.write_text("")
        cli("sync")
        ids=[run(f"return demo.{name}()")["approval_id"] for name in ("delete_db","delete_note")]
        for aid in ids:
            cli("approve",aid)
        removed=tools.pop(0)
        cli("sync")
        tools.append(removed)
        cli("sync")
        def states():
            return {a["approval_id"]:a["status"] for a in cli("approvals","list")["approvals"]}
        assert states()[ids[0]]=="REJECTED"
        assert run("return demo.delete_note()",approval_id=ids[1])["ok"]
        assert calls.pop()==("delete_note",{})
        stale=run("return demo.delete_db()")["approval_id"]
        cli("approve",stale)
        removed["inputSchema"]={"properties":{"id":{"type":"string"}}}
        cli("sync")
        denied=run("w=demo.create_note(); return demo.delete_db()",approval_id=stale)
        assert denied["code"]=="INVALID_APPROVAL" and denied["stage"]=="preflight"
        assert not calls
        tools[:]=[{"name":"get_info","inputSchema":{"properties":{"type":{"enum":["choice"]}}}}]
        cli("sync")
        assert "SCHEMA_VIOLATION" in str(rpc("demo.get_info",{"type":"other"}))
        assert not calls
        # Definition drift is checked on every invocation, including retries.
        tools[0]["inputSchema"]={"required":["x"]}
        for _ in range(2):
            assert rpc("demo.get_info",{})["isError"]
        assert not calls
        tools[:]=[{"name":"getInfo"},{"name":"commit"}]
        cli("sync")
        config.write_text('[tools."demo.getInfo"]\nallowed_principals=[]')
        delta=rpc("actp.find",{"since_rev":0,"limit":1})["structuredContent"]
        assert delta["added"][0]["tool_name"]=="demo.commit",delta
        plan="return demo.commit(n=2)"
        pending=run(plan)
        assert pending["code"]=="APPROVAL_REQUIRED" and not calls
        aid=pending["approval_id"]
        cli("approve",aid)
        assert run(plan,approval_id=aid)["ok"]
        assert run(plan,approval_id=aid)["code"]=="INVALID_APPROVAL"
        assert calls==[("commit",{"n":2})]
    finally:
        server.terminate()
        server.wait(timeout=5)
        upstream.shutdown()
