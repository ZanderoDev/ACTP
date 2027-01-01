"""Use the original unittest methods, fixture server and assertions with native services."""
import importlib.util
import json
import os
import stat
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
    sys.modules[name]=module
    spec.loader.exec_module(module)
    return module


class Native:
    def __init__(self, home_dir):
        self.home = Path(home_dir)
        self.token_path=self.home/"tokens.json"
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

    def list_tokens(self):
        return self.cli("tokens","list")["tokens"]

    def authenticate_bearer(self,header):
        try:
            return fixture("authenticate",self.home,header=header)
        except ValueError:
            return None

    def create_token(self, harness, principal, scopes=None):
        try:
            data = self.cli("tokens","create","--harness",harness,"--principal",principal,
                            *(["--scopes",*scopes] if scopes is not None else []))
        except subprocess.CalledProcessError as exc:
            raise ValueError(exc.output) from exc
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


def fixture(op, home="", **data):
    program = Path(app).resolve().parents[1]/"parity"/"parity.exe"
    line=json.dumps(dict(op=op,name=str(home),**data))
    reply=json.loads(subprocess.check_output([program,"--stream"],input=line+'\n{"op":"close"}\n',
                                            timeout=15,text=True))
    if "error" in reply:
        raise ValueError(reply["error"])
    return reply["value"]


class KeyRing:
    def __init__(self,home):
        self.home=Path(home)
        self.key_path=self.home/"master.key"
        try:
            self.active_key_id
        except ValueError as e:
            if self.key_path.exists() and stat.S_IMODE(self.key_path.stat().st_mode)!=0o600:
                raise PermissionError from e
            raise

    @property
    def active_key_id(self):
        return fixture("active_key",self.home)

    @property
    def key_ids(self):
        return fixture("key_ids",self.home)

    def rotate_key(self):
        return fixture("rotate",self.home)

    def derive_secret(self,gateway_id,principal_id,session_id,purpose,key_id=None):
        kid,raw=fixture("derive",self.home,gateway=gateway_id,principal=principal_id,
                         session=session_id,purpose=purpose,kid=key_id)
        return kid,bytes.fromhex(raw)

    def sign_record(self,purpose,data):
        return fixture("sign",self.home,purpose=purpose,data=data)

    def verify_record(self,purpose,data,kid,sig):
        return fixture("verify",self.home,purpose=purpose,data=data,kid=kid,sig=sig)


def native_cli(argv):
    run=subprocess.run([app,*argv],capture_output=True,text=True,timeout=15)
    sys.stdout.write(run.stdout)
    sys.stderr.write(run.stderr)
    return run.returncode


def install(client,manager,output_path=None,apply=False):
    args=[*manager.cmd,"install",client]
    if output_path:
        args.extend(["--output",output_path])
    if apply:
        args.append("--apply")
    home=Path.home() if output_path is None else Path(output_path).parent
    result=subprocess.run(args,capture_output=True,text=True,env=dict(os.environ,HOME=str(home)),timeout=20)
    if result.returncode==1:
        raise ValueError(result.stdout)
    result.check_returncode()
    return json.loads(result.stdout)


bridge = reference("test_mcp_schema_bridge")
bridge.ACTPGatewayEngine, bridge.ACTPHTTPGateway = Native, HTTP
suite = unittest.defaultTestLoader.loadTestsFromTestCase(bridge.BridgeCases)
vnext=reference("test_gateway_vnext")
vnext.ACTPGatewayEngine,vnext.ACTPHTTPGateway=Native,HTTP
vnext.KeyRing, vnext.cli_main = KeyRing,native_cli
vnext.redact_sensitive=lambda value:fixture("redact",value=value)
for name in ("01_keyring_hkdf_and_permissions","02_http_security_dual_era_and_auth",
             "03_universal_binding_http_stdio_delta_and_dual_endpoints","08_cli_bind_argument_orders_and_invalid_scheme"):
    suite.addTest(vnext.TestACTPGatewayVNext("test_"+name))
completion=reference("test_beta_completion")
completion.TokenManager,completion.install_client=Native,install
for name in ("default_install_targets","preserve_custom_config","hermes_merge"):
    suite.addTest(completion.Interop("test_"+name))
integration=reference("test_gateway_integration")
integration.ACTPGatewayEngine,integration.install_client=Native,install
suite.addTest(integration.GatewayIntegration("test_json_install_preserves_other_servers_and_inputs"))
execution=reference("test_gateway_execution")
execution.TokenManager=Native
suite.addTest(execution.ExecutionTests("test_parallel_token_updates"))
lifecycle=reference("test_policy_lifecycle")
lifecycle.KeyRing=KeyRing
suite.addTest(lifecycle.Lifecycle("test_key_rotation"))
inv=reference("test_beta_invariants")
inv.KeyRing,inv.main=KeyRing,native_cli
for name in ("bad_key","key_rotation","help_without_state"):
    suite.addTest(inv.Invariants("test_"+name))
result=unittest.TextTestRunner(verbosity=2).run(suite)
if not result.wasSuccessful() or result.skipped:
    sys.exit(1)
