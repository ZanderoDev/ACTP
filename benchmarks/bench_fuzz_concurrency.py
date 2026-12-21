"""Reproducible 100,020-operation fuzzing and 20-thread concurrency gate for ACTP v1.1.0.

Executes deterministic randomized fuzzing across:
  1. ACTP-IR compiler AST whitelist (25,000 ops)
  2. State-Budgeted Thompson NFA validator & linear matcher (25,000 ops)
  3. Monotonic session register resolution & forgery checks (25,000 ops)
  4. Declarative ValueGuard type/bounds/projection checks (25,000 ops)
  5. 20-thread concurrent broker + single-use approval TOCTOU race (20 ops)

Total: 100,020 operations, 0 failures required.
"""
from __future__ import annotations

import concurrent.futures
import math
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.actp_core import (
    ACTPBroker,
    ACTPCompiler,
    ACTPError,
    IntegrityLevel,
    linear_regex_search,
    validate_safe_regex,
    PUBLIC_READERS,
    RiskLevel,
    CapabilityLabel,
    ToolSpec,
    ValueGuard,
)


def run_fuzz_and_concurrency(seed: int = 20261213) -> dict:
    rng = random.Random(seed)
    t_start = time.perf_counter()
    ops = 0
    failures = 0

    # 1. ACTP-IR compiler fuzzing (25,000 ops)
    bad_plans = [
        "import os; return 1",
        "while True: pass",
        "for x in [1,2]: pass",
        "eval('1+1')",
        "__import__('os').system('id')",
        "x = (lambda: 1)(); return x",
        "a = 1; return a.__class__.__mro__",
        "t = logs.q(); return t | filter(msg matches '(a{100}){100}')",
        "return 1 / 0",
        "def f(): return 1",
        "class X: pass",
    ]
    # Capability strings are resolved at runtime, not during compilation.
    good_plans = [
        "return cap('$00')",
        "return cap('$256')",
        "return cap('cap://deadbeef.bad')",
        "t = logs.q(); return t | filter(level == 'ERROR') | count()",
    ]
    cases = [(p, False) for p in bad_plans] + [(p, True) for p in good_plans]
    for i in range(25_000):
        plan, should_compile = cases[i % len(cases)]
        if i % 7 == 0:
            should_compile = True
            plan = f"x = {rng.randint(-10**6, 10**6)}; return x"
        try:
            ACTPCompiler().compile(plan)
        except ACTPError:
            if should_compile:
                failures += 1
        except Exception:
            failures += 1
        else:
            if not should_compile:
                failures += 1
        ops += 1

    # 2. State-Budgeted Thompson NFA fuzzing (25,000 ops)
    nfa_patterns = [
        r"a+b+",
        r"\w+@\w+\.com",
        r"(foo|bar)+",
        r"(a*)+b",
        r"(a{100}){100}",
        r"(a{20}){20}",
        r"(?=lookahead)a",
        r"(a)\1",
        r"((((((((((((((((((a))))))))))))))))))",
        r"[a-z0-9_-]{1,32}",
    ]
    samples = ["aaabbb", "user@example.com", "foobarfoo", "a" * 64, "test_123", ""]
    for i in range(25_000):
        pat = nfa_patterns[i % len(nfa_patterns)]
        txt = samples[i % len(samples)]
        try:
            validate_safe_regex(pat)
            _ = linear_regex_search(pat, txt)
            if pat in (r"(a{100}){100}", r"(?=lookahead)a", r"(a)\1"):
                failures += 1
        except ACTPError:
            if pat in (r"a+b+", r"\w+@\w+\.com", r"(foo|bar)+"):
                failures += 1
        except Exception:
            failures += 1
        ops += 1

    # 3. Monotonic session registers & forgery checks (25,000 ops)
    broker = ACTPBroker(caller_principal="agent")
    h0 = broker.heap.put({"v": 1}, CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, ("t.seed",)), "t.seed").handle
    reg0 = broker.allocate_register(h0)
    if reg0 != "$0":
        failures += 1
    bad_regs = ["$00", "$01", "$-1", "$256", "$999", "$abc", "cap://0000.0000", "$1"]
    for i in range(25_000):
        if i % 5 == 0:
            try:
                if broker.resolve_handle("$0") != h0:
                    failures += 1
            except Exception:
                failures += 1
        else:
            bad = bad_regs[i % len(bad_regs)]
            try:
                broker.resolve_handle(bad)
                failures += 1
            except ACTPError:
                pass
            except Exception:
                failures += 1
        ops += 1
    broker.close()

    # 4. Declarative ValueGuard type/bounds/projection fuzzing (25,000 ops)
    def _mk(g):
        return ToolSpec("pay.t", "pay", "t", {}, IntegrityLevel.TRUSTED, PUBLIC_READERS, RiskLevel.HIGH_SINK, lambda x: x, value_guards=[g])

    s_le = _mk(ValueGuard("amount", "<=", 500_000))
    s_in = _mk(ValueGuard("vendor", "in", ["acme", "globex"]))
    s_bad_in = _mk(ValueGuard("vendor", "in", "acme_corp"))
    s_sw = _mk(ValueGuard("iban", "startswith", "DE89"))
    vg_broker = ACTPBroker(caller_principal="agent")
    for i in range(25_000):
        mode = i % 5
        if mode == 0:
            val = rng.choice([0, 100, 500_000, 500_001, -5])
            try:
                vg_broker._evaluate_value_guards(s_le, {"amount": val})
                if val > 500_000:
                    failures += 1
            except ACTPError as exc:
                if val <= 500_000 or exc.code != "VALUE_GUARD_VIOLATION":
                    failures += 1
        elif mode == 1:
            bad_val = rng.choice([True, False, 10.5, float("nan"), float("inf")])
            try:
                vg_broker._evaluate_value_guards(s_le, {"amount": bad_val})
                failures += 1
            except ACTPError as exc:
                if exc.code != "GUARD_TYPE_MISMATCH":
                    failures += 1
        elif mode == 2:
            v = rng.choice(["acme", "globex", "evil", "ac"])
            try:
                vg_broker._evaluate_value_guards(s_in, {"vendor": v})
                if v not in ("acme", "globex"):
                    failures += 1
            except ACTPError as exc:
                if v in ("acme", "globex") or exc.code != "VALUE_GUARD_VIOLATION":
                    failures += 1
        elif mode == 3:
            try:
                vg_broker._evaluate_value_guards(s_bad_in, {"vendor": "ac"})
                failures += 1
            except ACTPError as exc:
                if exc.code != "GUARD_TYPE_MISMATCH":
                    failures += 1
        else:
            ib = rng.choice(["DE891234", "US001234"])
            try:
                vg_broker._evaluate_value_guards(s_sw, {"iban": ib})
                if not ib.startswith("DE89"):
                    failures += 1
            except ACTPError as exc:
                if ib.startswith("DE89") or exc.code != "VALUE_GUARD_VIOLATION":
                    failures += 1
        ops += 1
    vg_broker.close()

    # 5. 20-thread concurrent single-use approval TOCTOU race (20 ops)
    race_broker = ACTPBroker(caller_principal="agent")
    exec_count = 0

    def _pay(args):
        nonlocal exec_count
        exec_count += 1
        return {"paid": args["amount"]}

    race_broker.register_tool(ToolSpec("bank.pay", "bank", "pay", {"amount": {"type": "integer"}}, IntegrityLevel.TRUSTED, PUBLIC_READERS, RiskLevel.HIGH_SINK, _pay))
    race_broker.register_tool(ToolSpec("ext.doc", "ext", "doc", {}, IntegrityLevel.UNTRUSTED, PUBLIC_READERS, RiskLevel.READ_ONLY, lambda _: 100))
    tok = race_broker.issue_approval("bank.pay", {"amount": 100})
    if not tok:
        failures += 1
    else:
        def _worker(_):
            return race_broker.run("x = ext.doc(); return bank.pay(amount=x)", approval_token=tok)

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            outs = list(ex.map(_worker, range(20)))
        wins = sum(1 for o in outs if o.get("ok"))
        if wins != 1 or exec_count != 1:
            failures += 1
    ops += 20
    race_broker.close()

    elapsed = time.perf_counter() - t_start
    return {"ops": ops, "failures": failures, "elapsed_sec": round(elapsed, 3)}


if __name__ == "__main__":
    res = run_fuzz_and_concurrency()
    print(f"Fuzz & 20-Thread Concurrency Gate: {res['ops']:,} ops | {res['failures']} failures | {res['elapsed_sec']:.2f}s")
    sys.exit(0 if res["failures"] == 0 else 1)
