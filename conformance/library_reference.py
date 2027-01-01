"""Run original test methods unmodified, replacing library entry points with native RPC.

The Python process owns fixture functions and assertions. Actual plan execution,
callback ordering, guards, extraction and schema decisions run in MoonBit.
"""
from dataclasses import asdict
import importlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from types import SimpleNamespace


exe, root = sys.argv[1:]
sys.path[:0] = [str(Path(root).resolve()), str(Path(root,"tests").resolve())]
from src.labels import ACTPError
import src.schema
import src.actp_extensions
import src.gateway.installers

callbacks = {}
def send(data):
    worker.stdin.write(json.dumps(data, allow_nan=False) + "\n")
    worker.stdin.flush()


def rpc(op, **kw):
    send(dict(op=op, **kw))
    while True:
        line = worker.stdout.readline()
        if not line:
            raise RuntimeError("native fixture exited unexpectedly")
        result = json.loads(line)
        if "callback" in result:
            fn = callbacks[result["callback"]]
            try:
                ret = fn(result["args"])
            except ArithmeticError:
                send(dict(ok=False))
            else:
                send(dict(ok=True,value=ret))
            continue
        if "exception" in result:
            raise RuntimeError(result["exception"])
        if "error" in result:
            raise ACTPError(result["error"],result.get("message",result["error"]))
        return result["value"]


def normalize(schema):
    return rpc("normalize",schema=schema)


def validate(name, args, schema):
    rpc("validate",schema=schema,value=args)


def validate_safe_regex(p):
    rpc("validate_regex",name=p)


def linear_regex_search(p,t):
    return rpc("regex",name=p,value=t)


class Regex:
    MAX_STATES=512
    MAX_EPSILON_TRANSITIONS=1024
    def __init__(self,p):
        try:
            count,self._eps_count = rpc("regex_size",name=p)
            self.states=range(count)
        except ACTPError as e:
            raise ValueError(str(e)) from e
        self.p = p

    def search(self,t):
        return linear_regex_search(self.p,t)


def tiered_q_extract(raw,schema):
    return rpc("tiered",value=raw,schema=schema)


def autogate_infer_policy(meta):
    return rpc("autogate",value=meta)


def rules(guards):
    return [{k:v for k,v in asdict(g).items() if v is not None} for g in guards]


def check_static_guards(guards,args):
    rpc("guards",guards=rules(guards),value=args)


class Broker:
    def __init__(self,plan_options=None,**options):
        callbacks.clear()
        if plan_options is not None:
            options.update(asdict(plan_options))
        self.tools={}
        self.heap=self
        if "q_llm_extractor" in options:
            fn=options.pop("q_llm_extractor")
            callbacks["extractor"]=lambda pair:fn(*pair)
            options["custom"]=True
        rpc("open",**options)

    def put(self,data,label,source):
        return SimpleNamespace(handle=rpc("put",value=data,name=label.provenance,
                                        integrity=label.integrity,readers=sorted(label.readers)))

    def allocate_register(self,handle):
        return rpc("allocate",name=handle)

    @property
    def control_plane_taint(self):
        return rpc("taint")


    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()

    def close(self):
        callbacks.clear()

    def run(self,plan,approval_token="",*,rollback_on_error=False,
            allow_raw_untrusted_return=False,idempotency_scope="default"):
        return rpc("run",name=plan,approval=approval_token,rollback=rollback_on_error,
                   raw=allow_raw_untrusted_return,scope=idempotency_scope)

    def issue_approval(self,name,args):
        return rpc("approve",name=name,value=args)

    def register_tool(self,t,allow_overwrite=False):
        rpc("register",name=t.name,schema=t.input_schema,summary=t.summary,
            integrity=t.output_integrity,readers=sorted(t.output_readers),risk=t.risk_level,
            overwrite=allow_overwrite,untrusted=t.untrusted_metadata,return_type=t.return_type,
            egress=t.egress_principal,undo=t.compensate is not None,guards=rules(t.value_guards))
        self.tools[t.name]=t
        callbacks[t.name] = t.handler
        if t.compensate:
            callbacks["undo:"+t.name] = lambda pair:t.compensate(*pair)

    def tool(self,name,*,risk=0,integrity=0,readers=("*",),compensate=None,
             allow_overwrite=False,input_schema=None):
        def install(fn):
            spec = src.schema.ToolSpec(name,name.split(".")[0],name,input_schema or {},
                                       integrity,frozenset(readers),risk,fn,compensate=compensate)
            self.register_tool(spec,allow_overwrite)
            return fn
        return install

    def find(self,name,detail="compact",k=5,namespace=None):
        return rpc("find",name=name,detail=detail,k=k,ns=namespace)

    @staticmethod
    def _default_q_llm_extractor(raw,schema):
        return rpc("extract",value=raw,schema=schema)

    def _validate_q_extract_output(self,data,schema):
        data.update(rpc("validate_q",value=data,schema=schema))


def load_policies(home):
    policy=rpc("policy",name=(home/"policies.toml").read_text())
    return SimpleNamespace(effective_value_guards=lambda key:rpc("rule",name=key,value=policy)["value_guards"])


def merge(client,original,snippet,template):
    try:
        return rpc("merge",name=client,original=original,snippet=snippet)
    except ACTPError as exc:
        raise ValueError(str(exc)) from exc


ENTRY_POINTS = dict(_extract_fields=lambda raw,schema:rpc("fields",value=raw,schema=schema),
                    safe_template_render=lambda fmt,kwargs:rpc("template",name=fmt,value=kwargs),
                    _local_name=lambda raw:rpc("alias",name=raw),check_static_guards=check_static_guards,
                    _merge_config=merge,ACTPBroker=Broker, linear_regex_search=linear_regex_search,
                    LinearRegexEngine=Regex,validate_safe_regex=validate_safe_regex,
                    _normalize_input_schema=normalize,validate_object_against_schema=validate,
                    tiered_q_extract=tiered_q_extract,autogate_infer_policy=autogate_infer_policy)
METHODS = {
    "gateway_boundaries.Boundaries": "guard_order union blank_lines template template_rejected_before_write",
    "v110_features.TestACTPv110Features": "*",
    "numeric_order.NumericOrder": "*",
    "signed_literals.SignedLiterals": "*",
    "regex_escapes.ControlEscapes": "*",
    "group_count.GroupCount": "*",
    "conformance.Conformance": "*",
    "mcp_schema_bridge.SchemaCases": "*",
    "planning.PlanningTests": "preflight limits dynamic_and_strict fusion_differential join_budget",
    "gateway_defaults.GatewayDefaults": "alias_exhaustion",
    "policy_defaults.PolicyTests": "classification integrity single_use",
    "beta_completion.Interop": "join sort catalog anchors",
    "beta_contracts.CoreContracts": "per_parameter nested_membership_is_order_independent invalid_tool_schema_at_construction schema_contracts rollback_and_argument_identity regex gate",
    "beta_reliability.Reliability": "regex",
    "beta_invariants.Invariants": "cache_labels_without_repeating_write schema_traversal assignment_conflict regex enum nested_enum enum_assignments enum_empty enum_canonical ascii_numeric decoded_conflicts signed_fallback untrusted_field_names duplicate_fields schema_hints text_null alias merge config_scope",
    "policy_lifecycle.Lifecycle": "tuple rollback_terminal dynamic_preflight static_types metadata extract predicates configs template",
}

with subprocess.Popen([exe,"--stream"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                      text=True,encoding="utf-8") as worker:
    try:
        src.schema._normalize_input_schema=normalize
        src.schema.check_static_guards=check_static_guards
        src.actp_extensions.tiered_q_extract=tiered_q_extract
        src.gateway.installers._merge_config=merge
        suite=unittest.TestSuite()
        for qualified, methods in METHODS.items():
            mod,name=qualified.split(".")
            m=importlib.import_module("test_"+mod)
            for entry,fn in ENTRY_POINTS.items():
                if hasattr(m,entry):
                    setattr(m,entry,fn)
            cls=getattr(m,name)
            if name=="TestACTPv110Features":
                m.load_policies=load_policies
            if name=="Invariants":
                cls.broker=lambda self: Broker()
            if methods=="*":
                suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(cls))
            else:
                for method in methods.split():
                    suite.addTest(cls("test_"+method))
        result=unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful() or result.skipped:
            sys.exit(1)
    finally:
        send({"op":"close"})
        worker.wait(timeout=10)
