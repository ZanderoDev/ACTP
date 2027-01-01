"""Run the pinned Python library and MoonBit on identical fixtures, including errors.

Usage: python -I conformance/differential.py path/to/parity.exe path/to/reference
"""
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

exe, root = sys.argv[1:]
sys.path.insert(0, str(Path(root).resolve()))
from src import (ACTPBroker, PlanOptions, ToolSpec, IntegrityLevel, RiskLevel,
                 PUBLIC_READERS, ACTPSGIEIndex, baselines)
from src.linear_regex import linear_regex_search


def reference(case):
    data = dict(case)
    if "regex" in data:
        return linear_regex_search(data["regex"], data["text"])
    if "steps" in data:
        traces = baselines.simulate_append_only_conversation(
            data["prefix"], [(s["call"], s["response"]) for s in data["steps"]],
            data["final"], data["cache"])
        return dict(traces=list(map(asdict, traces)),
                    metrics=asdict(baselines.make_run_metrics("a","w","t",traces)))
    opts = PlanOptions(**{k:data.pop(k) for k in PlanOptions.__annotations__ if k in data})
    tools = data.pop("tools", [])
    search = data.pop("find",None)
    detail = data.pop("detail",None)
    namespace = data.pop("namespace",None)
    plans = data.pop("plans",None)
    query = data.pop("query", None)
    k = data.pop("k", 5)
    raw = data.pop("raw", False)
    plan = data.pop("plan", None)
    with ACTPBroker(session_id="test", session_secret=b"0123456789abcdef0123456789abcdef",
                    plan_options=opts, **data) as b:
        for tool in tools:
            name = tool["name"]
            b.register_tool(ToolSpec(name, name.partition(".")[0], tool.get("summary",""),
                tool.get("schema",{}), IntegrityLevel(tool.get("integrity",0)),
                PUBLIC_READERS, RiskLevel(tool.get("risk",0)),
                lambda _, t=tool: t.get("value"), untrusted_metadata=tool.get("untrusted_metadata",False)))
        if search is not None:
            return b.find(search,detail,k,namespace=namespace)
        if plans is not None:
            return [b.run(p) for p in plans]
        if query is not None:
            return ACTPSGIEIndex(list(b.tools.values())).search(query,k)
        return b.run(plan,allow_raw_untrusted_return=raw)


def cases():
    vectors = json.loads((Path(__file__).parent/"cases.json").read_text())
    for fuse in [False, True]:
        for name, plan, _ in vectors["cases"]:
            yield "shared", dict(tools=[dict(name="logs.query",value=vectors["rows"])],
                                 plan=plan,strict_types=fuse,fuse_filter_count=fuse)
        for n in [2**53,10**350]:
            rows = [{"n":n+1},{"n":n}]
            for op in [">","<=","<",">="]:
                yield "numeric",dict(plan=f"return {rows} | filter(n {op} {n}) | count()",fuse_filter_count=fuse)
            yield "numeric",dict(plan=f"return {rows} | sort('n')",fuse_filter_count=fuse)
        yield "numeric",dict(plan="return [9007199254740993] | filter(x > 9007199254740992.0) | count()",fuse_filter_count=fuse)
        rng = random.Random(13)
        for _ in range(100):
            rows = [rng.randrange(10) for _ in range(rng.randrange(25))]
            threshold = rng.randrange(10)
            yield "fusion",dict(plan=f"return {rows} | filter(x > {threshold}) | count()",fuse_filter_count=fuse)
    for pattern in [r"\a",r"[\a]",r"[^\a]",r"[\a-\t]","[\x06-\\a]",
                    r"\\a",r"[\b]",r"\babc\b",r"[\t-\f]",r"[\n-\v]"]:
        for text in [*map(chr,range(128)),"",r"\a","abc","abc!","abcx"]:
            yield "regex",dict(regex=pattern,text=text)
    rows=[{},{"k":None},{"k":"None"},{"k":1},{"k":"1"},{"k":True},{"k":"True"}]
    for subset in [rows,rows[:2],rows[1:3],[rows[0],rows[2]],rows[3:5],rows[5:],
                   [1,"1"],[{"k":[1]},{"k":"[1]"}],[{},{}],[],
                   [{"k":1},{"k":True},{"k":"ok"},{"k":1},{"k":None}]]:
        for items in [subset,subset[::-1]]:
            yield "groups",dict(plan="return demo.rows()|group_count('k')",tools=[dict(name="demo.rows",value=items)])
    for plan in ["return -2","return -0.25","return -9007199254740993",
                 "return {'z':1,'b':2}","return q_extract('error',schema={'x':'bool'})",
                 "return get({'key':1},'key')","return branch(False,1,2)","return template('hi {x}',x='you')",
                 "return [1,2]|slice(1)","return [1,2]|count()","return 'λ😎'","x=1;return x","1"]:
        yield "values",dict(plan=plan)
    for plan in ["","return cap('$0')","return cap('forged')","return get({},'__class__')",
                 "return get({},'x')","return get(1,'x')","return 1 | count()",
                 "return __import__('os')","return x","return nope.fake()",
                 "return q_extract('x',schema={'x':'str'})","return template('{x.__class__}',x=1)",
                 "return template('{x}')","return 'a'\x00","return -True","return --2",
                 "x=1;return -x","return -1e999","return "+"["*21+"1"+"]"*21,
                 "return "+str(list(range(300))),"return 1"+" "*16384]:
        yield "rejections",dict(plan=plan)
    for raw in [False,True]:
        for limit in [1,100]:
            yield "quarantine",dict(plan="return web.read()",raw=raw,inline_cap_tokens=limit,
                                    tools=[dict(name="web.read",integrity=2,value={"x":"hello"})])
    for opts in [dict(max_q_entropy_per_call=0),dict(max_q_entropy_per_plan=0),dict(max_q_entropy_per_session=0)]:
        yield "entropy",dict(plan="return q_extract('error',schema={'x':'bool'})",**opts)
    yield "limits",dict(plan="return [1,2,3]",max_rows=2)
    yield "limits",dict(plan="return [1,2,3]|filter(x>1)|count()",max_pipeline_rows=4)
    yield "limits",dict(plan="return [{'k':1}]|join([{'k':1},{'k':1}],on='k')",max_join_rows=1)
    yield "limits",dict(plan="return ['ab','ab']|filter(regex(x,'a'))",max_regex_scan_chars=3)
    for q in ["","STRIPE","invoice","helm","vermilion","database","scale pod","oncall","crm","pay","USD","pay invoice"]:
        yield "sgie",dict(query=q,tools=[dict(name="aa.other",schema={"properties":{"color":{"enum":["vermilion"]}}}),
                     *[dict(name=n) for n in ("aa.next","zz.stripe","zz.k8s","zz.getInvoice","data.sql","demo.page")]])
    tools = [dict(name="data.read",value=[dict(id=1)],summary="Read DB records"),
             dict(name="logs.query",summary="Search production error logs"),
             dict(name="ops.ticket",summary="Open incident",risk=1),
             dict(name="ext.logs",summary="  Public\t\nresults\x7f " + "α"*165,
                  integrity=2,untrusted_metadata=True,
                  schema={"type":"object","properties":{"name":{"type":"string","enum":["A","B"]},
                          "count":{"type":["integer","null"]}},"required":["name"]})]
    for q in ("*","", "db", "logs", "bug report", "ext.logs", "data.read","zzzz"):
        for detail in ("compact","full","catalog"):
            for ns in (None,"ext","data","missing"):
                for k in (-1,0,1,5):
                    yield "find",dict(tools=tools,find=q,detail=detail,namespace=ns,k=k)
    for limit in [0,1,2,10,256]:
        for strict in [False,True]:
            yield "registers",dict(plans=["return 1","return 1","return 2","return 3",
                                      "return cap('$0')","return cap('$1')","return cap('$255')"],
                                      max_registers=limit,strict_registers=strict)
    for raw in ("'alpha'","[1,2,3]","{'x':2}","[{'x':1},{'x':2}]"):
        for ram in (0,6,32):
            for disk in (5,128):
                yield "spill",dict(plan="return "+raw,inline_cap_tokens=0,max_ram_bytes=ram,max_disk_bytes=disk)
    for q in ("return logs.fake()","return data.rea()","return aaa.bbb()","return ops.tickets()",
              "return true","return false","return null","return True","return None",
              "return branch(True, data.read(), data.read())","x=data.read(); return data.read()",
              "return 1 | count()","return {'a':1}|count()","return data.read()|count()",
              "return data.read()|filter(id>0)|count()","return data.read()|group_count('id')"):
        for strict in (False,True):
            yield "planner",dict(tools=tools,plan=q,strict_types=strict,max_tool_sites=1)
    for cache in [True,False]:
        for count in [0,1,3,20]:
            yield "billing",dict(prefix=120,steps=[dict(call=i+1,response=5*i+3) for i in range(count)],final=10,cache=cache)


def compare(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False)


rows=list(cases())
with tempfile.TemporaryDirectory() as d:
    p=Path(d)/"requests.json"
    p.write_text(json.dumps([c for _,c in rows]))
    out=subprocess.check_output([exe,str(p)],timeout=90)
    replies=[json.loads(line) for line in out.splitlines()]
errors=Counter()
for (group,case),actual in zip(rows,replies,strict=True):
    expected=reference(case)
    if compare(expected)!=compare(actual):
        errors[group]+=1
        if errors[group]<=30:
            print(group,str(case)[:95],str(expected)[:380],str(actual)[:380])
print("cases",len(rows),dict(Counter(k for k,_ in rows)),"mismatches",sum(errors.values()),dict(errors))
if errors:
    sys.exit(1)
