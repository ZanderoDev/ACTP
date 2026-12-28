"""Exercise the pinned method, body and connection-close cases over real TCP."""
import http.client
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as home:
    server = subprocess.Popen([sys.argv[1], "--home", home, "serve", "--port", "0"],
                              stderr=subprocess.PIPE, text=True)
    try:
        address = server.stderr.readline().strip().split("http://")[-1]

        def check(method, expected, *, path="/mcp", body=None, origin="http://localhost"):
            client = http.client.HTTPConnection(address, timeout=3)
            try:
                client.request(method, path, body=body, headers={"Origin": origin})
                response = client.getresponse()
                data = response.read()
                assert response.status == expected, (method, path, response.status, data)
                assert response.will_close
                if method == "HEAD":
                    assert data == b""
            finally:
                client.close()

        for method in ("HEAD", "OPTIONS", "PATCH", "PUT"):
            check(method, 405)
            check(method, 403, origin="null")
        for method in ("GET", "DELETE", "PUT"):
            check(method, 405)
        check("POST", 401, body=b"{}")
        check("GET", 400, path="/health", body=b"fixture")
        check("DELETE", 400, body=b"fixture")
    finally:
        server.terminate()
        server.wait(timeout=5)

with tempfile.TemporaryDirectory() as home:
    server = subprocess.Popen([sys.argv[1], "--home", home, "serve", "--host", "::1", "--port", "0"],
                              stderr=subprocess.PIPE, text=True)
    try:
        address = server.stderr.readline().strip().split("http://")[-1]
        assert address.startswith("[::1]:"), address
        client = http.client.HTTPConnection(address, timeout=3)
        client.request("GET", "/health")
        response = client.getresponse()
        assert response.status == 200
        response.read()
        client.close()
    finally:
        server.terminate()
        server.wait(timeout=5)

import json
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    home=Path(tmp)
    def cli(*args):
        return json.loads(subprocess.check_output([sys.argv[1],"--home",home,*args]))

    token=cli("tokens","create","--principal","alice","--harness","test")
    revoked=cli("tokens","create","--principal","bob","--harness","test")
    cli("tokens","revoke",revoked["token_id"])
    server=subprocess.Popen([sys.argv[1],"--home",home,"serve","--port","0","--require-protocol-version"],
                            stderr=subprocess.PIPE,text=True)
    try:
        address=server.stderr.readline().strip().split("http://")[-1]
        modern="2026-07-28"
        legacy="2025-11-25"
        def call(method,status=200,params=None,*,extra=None,version=modern,auth=token,path="/mcp"):
            headers={"Content-Type":"application/json"}
            if auth:
                headers["Authorization"]="Bearer "+auth["bearer_token"]
            if version:
                headers["MCP-Protocol-Version"]=version
            headers.update(extra or {})
            body=json.dumps(dict(jsonrpc="2.0",method=method,id=1,params=params or {}))
            conn=http.client.HTTPConnection(address,timeout=5)
            try:
                conn.request("POST",path,body,headers)
                response=conn.getresponse()
                raw=response.read()
                assert response.status==status,(method,response.status,raw)
                assert response.getheader("access-control-allow-origin") is None
                if headers.get("Accept")=="text/event-stream":
                    assert "text/event-stream" in response.getheader("Content-Type")
                    assert raw.startswith(b"event: message\ndata: ") and raw.endswith(b"\n\n")
                    raw=raw.split(b"data: ",1)[1]
                return json.loads(raw)
            finally:
                conn.close()
        call("tools/list",401,auth=None)
        call("tools/list",401,auth=revoked)
        path=home/"tokens.json"
        backup=path.rename(home/"tokens.bak")
        path.symlink_to(backup)
        call("ping",401)
        path.unlink()
        backup.rename(path)
        call("ping")
        path.chmod(0o644)
        call("ping",401)
        path.chmod(0o600)
        call("ping")
        call("tools/list",403,extra={"Host":"evil.example.com"})
        call("tools/list",403,extra={"Origin":"https://evil.example.com"})
        call("tools/list",400,version=None)
        assert call("tools/list",400,{"_meta":{"io.modelcontextprotocol/protocolVersion":legacy}})["error"]["code"]==-32023
        assert call("tools/list",400,version="1999-01-01")["error"]["code"]==-32022
        assert call("unknown",404)["error"]["code"]==-32601
        result=call("server/discover",extra={"Mcp-Method":"server/discover"})["result"]
        assert modern in result["supportedVersions"] and result["mode"]=="native"
        assert call("initialize",params={"protocolVersion":legacy},version=legacy)["result"]["protocolVersion"]==legacy
        call("ping",extra={"Accept":"text/event-stream"})
        tools=call("tools/list")["result"]["tools"]
        assert [t["name"] for t in tools]==["actp.find","actp.run"]
        for t,read in zip(tools,[True,False]):
            assert t["annotations"]==dict(readOnlyHint=read,destructiveHint=not read,idempotentHint=read,openWorldHint=not read)
        config=home/"policies.toml"
        for bad in ('[gateway]\nhost=""','created=2025-01-01','[defaults]\negress_principal=3',
                    '[tools."demo.commit"]\nvalue_guards=["n"]','[gateway]\ncas_mode="persistent"'):
            config.write_text(bad)
            call("tools/list",503)
        config.unlink()
        call("tools/list",503,path="/mcp/compat")
        config.write_text("[gateway]\ncas_mode='ephemeral'")
        call("tools/list")
    finally:
        server.terminate()
        server.wait(timeout=5)
