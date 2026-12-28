"""Use the original unittest methods, fixture server and assertions with native services."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
import threading

app, root = sys.argv[1:3]
sys.path.insert(0, str(Path(root).resolve()))


def reference(name):
    spec = importlib.util.spec_from_file_location(name, Path(root)/"tests"/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Native:
    def __init__(self, home_dir):
        self.cmd = [app, "--home", home_dir]
        self.binder = self.tokens = self.registry = self

    def cli(self, *args):
        return json.loads(subprocess.check_output([*self.cmd, *args], timeout=20))

    def bind_http(self, url, name):
        return self.cli("bind", url, "--name", name)

    def bind_stdio(self, command, name):
        return self.cli("bind","--name",name,"--",*command)

    def revoke_token(self, tid):
        return self.cli("tokens","revoke",tid)

    def create_token(self, harness, principal):
        data = self.cli("tokens","create","--harness",harness,"--principal",principal)
        return data["token_id"], data["bearer_token"]

    def approve(self, aid):
        result=self.cli("approve",aid)
        return result["ok"],result

    def get_approval(self, aid):
        return next(x for x in self.cli("approvals","list")["approvals"] if x["approval_id"]==aid)

    def close(self):
        # Each CLI subprocess already exited. The HTTP service owns the long-lived resources.
        pass


class HTTP:
    def __init__(self, engine, port, host="127.0.0.1"):
        self.cmd = [*engine.cmd,"serve","--host",host,"--port",str(port),"--require-protocol-version"]
        self.done = threading.Event()

    def start(self):
        self.child = subprocess.Popen(self.cmd, stderr=subprocess.PIPE, text=True)
        endpoint = self.child.stderr.readline().strip().split("http://")[-1]
        return "127.0.0.1", int(endpoint.split(":")[-1])

    def serve_forever(self):
        self.done.wait()

    def shutdown(self):
        self.child.terminate()
        self.child.wait(timeout=5)
        self.child.stderr.close()
        self.done.set()


bridge = reference("test_mcp_schema_bridge")
bridge.ACTPGatewayEngine, bridge.ACTPHTTPGateway = Native, HTTP
suite = unittest.defaultTestLoader.loadTestsFromTestCase(bridge.BridgeCases)
vnext=reference("test_gateway_vnext")
vnext.ACTPGatewayEngine,vnext.ACTPHTTPGateway=Native,HTTP
suite.addTest(vnext.TestACTPGatewayVNext("test_03_universal_binding_http_stdio_delta_and_dual_endpoints"))
if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
    sys.exit(1)
