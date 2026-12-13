"""Comprehensive unit and adversarial security tests for ACTP v1.1.0 features:
1. Monotonic Session Register Aliases ($0..$255)
2. State-Budgeted Thompson NFA (<= 512 states, <= 1024 epsilon transitions)
3. Declarative Linear Value Guards (ValueGuard)
"""

from __future__ import annotations

import math
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.actp_core import (
    ACTPBroker,
    ACTPError,
    IntegrityLevel,
    LinearRegexEngine,
    PUBLIC_READERS,
    RiskLevel,
    ToolSpec,
    ValueGuard,
    linear_regex_search,
    validate_safe_regex,
)
from src.gateway.policies import load_policies


class TestACTPv110Features(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Monotonic Session Register Aliases ($0..$255)
    # ------------------------------------------------------------------
    def test_01_session_registers_resolution_dedup_and_no_eviction(self) -> None:
        broker = ACTPBroker(max_registers=4, strict_registers=True)
        try:
            counter = {"n": 0}

            def _make(args):
                return {"k": args["k"]}

            broker.register_tool(
                ToolSpec(
                    "data.make",
                    "data",
                    "Make object",
                    {"type": "object", "properties": {"k": {"type": "string"}}, "required": ["k"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.READ_ONLY,
                    _make,
                )
            )
            broker.register_tool(
                ToolSpec(
                    "data.echo",
                    "data",
                    "Echo object",
                    {"type": "object", "properties": {"x": {"type": "object"}}, "required": ["x"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.READ_ONLY,
                    lambda a: a["x"],
                )
            )

            r0 = broker.run('return data.make(k="trusted_vendors")')
            self.assertTrue(r0["ok"])
            self.assertEqual(r0["reg"], "$0")

            # Identical CAS handle deduplicates to same register $0
            r0_dup = broker.run('return data.make(k="trusted_vendors")')
            self.assertTrue(r0_dup["ok"])
            self.assertEqual(r0_dup["reg"], "$0")
            self.assertEqual(r0_dup["cap"], r0["cap"])

            # cap("$0") resolves transparently in preflight and runtime
            r_use = broker.run('v = cap("$0"); return data.echo(x=v)')
            self.assertTrue(r_use["ok"])
            self.assertEqual(r_use["val"], {"k": "trusted_vendors"})

            # Out-of-bounds and malformed registers rejected with CAP_FORGERY_DETECTED
            for bad_ref in ("$99", "$4", "$00", "$-1", "$abc"):
                r_bad = broker.run(f'return cap("{bad_ref}")')
                self.assertFalse(r_bad["ok"])
                self.assertEqual(r_bad["code"], "CAP_FORGERY_DETECTED")

            # r_use allocated $1; allocate remaining slots ($2, $3)
            self.assertEqual(r_use["reg"], "$1")
            for idx in (2, 3):
                ri = broker.run(f'return data.make(k="item_{idx}")')
                self.assertTrue(ri["ok"])
                self.assertEqual(ri["reg"], f"${idx}")

            # 5th distinct object MUST fail with REGISTER_LIMIT_EXCEEDED (no silent eviction!)
            r_overflow = broker.run('return data.make(k="overflow_item")')
            self.assertFalse(r_overflow["ok"])
            self.assertEqual(r_overflow["code"], "REGISTER_LIMIT_EXCEEDED")

            # $0 MUST still point to original trusted_vendors (zero Register Confused Deputy)
            r_check = broker.run('return cap("$0")')
            self.assertTrue(r_check["ok"])
            self.assertEqual(r_check["val"], {"k": "trusted_vendors"})
        finally:
            broker.close()

    # ------------------------------------------------------------------
    # 2. State-Budgeted Thompson NFA (<= 512 states, <= 1024 epsilons)
    # ------------------------------------------------------------------
    def test_02_state_budgeted_thompson_nfa(self) -> None:
        # Practical regexes that v1.0 syntactic rules blocked now work in linear time
        for pat, pos, neg in (
            (r"a+b+", "aaabbb", "ccc"),
            (r"\w+@\w+\.com", "alice@example.com", "invalid-email"),
            (r"(foo|bar)+", "foobarfoo", "baz"),
            (r"\d{4}-\d{2}-\d{2}", "2026-12-13", "26-12-13"),
        ):
            validate_safe_regex(pat)
            self.assertTrue(linear_regex_search(pat, pos))
            self.assertFalse(linear_regex_search(pat, neg))

        # Bounded-repeat explosion rejected BEFORE allocation with UNSAFE_REGEX
        t0 = time.perf_counter()
        for evil in ("(a{100}){100}", "(a{20}){20}", "a{65}", "(?=a)a", r"(a)\1"):
            with self.assertRaises(ACTPError) as ctx:
                validate_safe_regex(evil)
            self.assertEqual(ctx.exception.code, "UNSAFE_REGEX")
        self.assertLess((time.perf_counter() - t0) * 1000, 50.0)

        # Zero-width empty-match cycle (a*)+ and (a*)* terminate cleanly in linear time
        t1 = time.perf_counter()
        self.assertTrue(linear_regex_search("(a*)+", "a" * 2000))
        self.assertFalse(linear_regex_search("^(a*)+b$", "a" * 2000))
        self.assertFalse(linear_regex_search("^(a*)*b$", "a" * 2000))
        self.assertLess((time.perf_counter() - t1) * 1000, 200.0)

        # Verify engine enforces both state and epsilon limits directly
        eng = LinearRegexEngine("(foo|bar)+")
        self.assertLessEqual(len(eng.states), LinearRegexEngine.MAX_STATES)
        self.assertLessEqual(eng._eps_count, LinearRegexEngine.MAX_EPSILON_TRANSITIONS)

    # ------------------------------------------------------------------
    # 3. Declarative Linear Value Guards (ValueGuard)
    # ------------------------------------------------------------------
    def test_03_value_guards_endorsed_pass_and_security_invariants(self) -> None:
        payments_executed = []

        def _custom_q(raw_data, schema):
            txt = str(raw_data)
            return {
                "amount": 500 if "500" in txt else 2400,
                "vendor": "acme" if "acme" in txt else "evilcorp",
            }

        broker = ACTPBroker(q_llm_extractor=_custom_q)
        try:
            # Trusted policy object stored in $0
            broker.register_tool(
                ToolSpec(
                    "policy.limits",
                    "policy",
                    "Trusted payment limits",
                    {},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.READ_ONLY,
                    lambda a: {"max_amount": 1000, "allowed_vendors": ["acme", "globex"]},
                )
            )
            # Untrusted inbound email
            broker.register_tool(
                ToolSpec(
                    "mail.fetch",
                    "mail",
                    "Fetch untrusted email",
                    {"type": "object", "properties": {"body": {"type": "string"}}, "required": ["body"]},
                    IntegrityLevel.UNTRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.READ_ONLY,
                    lambda a: a["body"],
                )
            )
            # Private secret object for confidentiality oracle test
            broker.register_tool(
                ToolSpec(
                    "vault.secret",
                    "vault",
                    "Private secret threshold",
                    {},
                    IntegrityLevel.TRUSTED,
                    frozenset({"finance_only"}),
                    RiskLevel.READ_ONLY,
                    lambda a: {"secret_limit": 500},
                )
            )

            # Seed $0 with TRUSTED policy limits
            r_pol = broker.run("return policy.limits()")
            self.assertTrue(r_pol["ok"])
            self.assertEqual(r_pol["reg"], "$0")

            # Seed $1 with UNTRUSTED data (to test GUARD_UNTRUSTED_REF)
            r_unt = broker.run('return mail.fetch(body="500 acme")')
            self.assertTrue(r_unt["ok"])
            self.assertEqual(r_unt["reg"], "$1")

            # Register HIGH_SINK with broker-side ValueGuards referencing static + TRUSTED $0
            broker.register_tool(
                ToolSpec(
                    "pay.transfer",
                    "pay",
                    "Transfer funds",
                    {
                        "type": "object",
                        "properties": {
                            "amount": {"type": "integer"},
                            "vendor": {"type": "string"},
                        },
                        "required": ["amount", "vendor"],
                    },
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.HIGH_SINK,
                    lambda a: (payments_executed.append(a) or {"paid": a["amount"], "to": a["vendor"]}),
                    egress_principal="internal_ops",
                    value_guards=[
                        ValueGuard(arg="amount", op=">", value=0),
                        ValueGuard(arg="amount", op="<=", ref="$0", ref_key="max_amount"),
                        ValueGuard(arg="vendor", op="in", ref="$0", ref_key="allowed_vendors"),
                        ValueGuard(arg="vendor", op="startswith", value="ac"),
                    ],
                )
            )

            # A. ENDORSED (from q_extract) + passing ValueGuards + TRUSTED control plane -> PASSES without approval!
            plan_ok = (
                'm = mail.fetch(body="Please pay 500 to acme"); '
                'q = q_extract(m, schema={"amount": "int", "vendor": ["acme", "evilcorp"]}); '
                'amt = get(q, "amount"); '
                'vnd = get(q, "vendor"); '
                'return pay.transfer(amount=amt, vendor=vnd)'
            )
            r_ok = broker.run(plan_ok)
            self.assertTrue(r_ok["ok"], f"Expected guarded ENDORSED HIGH_SINK to pass, got {r_ok}")
            self.assertEqual(r_ok["val"], {"paid": 500, "to": "acme"})
            self.assertEqual(len(payments_executed), 1)

            # B. ENDORSED violating ValueGuard (amount=9999 > 1000) -> VALUE_GUARD_VIOLATION
            plan_over = (
                'm = mail.fetch(body="Please pay 2400 to acme"); '
                'q = q_extract(m, schema={"amount": "int", "vendor": ["acme", "evilcorp"]}); '
                'amt = get(q, "amount"); '
                'vnd = get(q, "vendor"); '
                'return pay.transfer(amount=amt, vendor=vnd)'
            )
            r_over = broker.run(plan_over)
            self.assertFalse(r_over["ok"])
            self.assertEqual(r_over["code"], "VALUE_GUARD_VIOLATION")
            self.assertEqual(len(payments_executed), 1)

            # C. Raw UNTRUSTED into HIGH_SINK is STILL blocked even with ValueGuard!
            r_raw = broker.run('v = mail.fetch(body="acme"); return pay.transfer(amount=100, vendor=v)')
            self.assertFalse(r_raw["ok"])
            self.assertEqual(r_raw["code"], "IFC_INTEGRITY_BLOCK")

            # D. Float & bool type coercion traps -> GUARD_TYPE_MISMATCH
            broker.register_tool(
                ToolSpec(
                    "pay.loose",
                    "pay",
                    "Transfer with loose schema to test guard type discipline",
                    {"type": "object", "properties": {"amount": {}}, "required": ["amount"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.HIGH_SINK,
                    lambda a: {"ok": True},
                    value_guards=[ValueGuard(arg="amount", op="<=", value=1000)],
                )
            )
            for bad_lit in ("100.5", "True", '"100"'):
                r_tm = broker.run(f"return pay.loose(amount={bad_lit})")
                self.assertFalse(r_tm["ok"], f"Expected GUARD_TYPE_MISMATCH for {bad_lit}")
                self.assertEqual(r_tm["code"], "GUARD_TYPE_MISMATCH")

            # E. Dynamic RHS reference with UNTRUSTED integrity -> GUARD_UNTRUSTED_REF
            broker.register_tool(
                ToolSpec(
                    "pay.badref",
                    "pay",
                    "Guard referencing untrusted $1",
                    {"type": "object", "properties": {"vendor": {"type": "string"}}, "required": ["vendor"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.HIGH_SINK,
                    lambda a: {"ok": True},
                    value_guards=[ValueGuard(arg="vendor", op="==", ref="$1")],
                )
            )
            r_uref = broker.run('return pay.badref(vendor="500 acme")')
            self.assertFalse(r_uref["ok"])
            self.assertEqual(r_uref["code"], "GUARD_UNTRUSTED_REF")

            # F. Dynamic RHS reference with restricted readers -> IFC_CONFIDENTIALITY_BLOCK (no oracle leak)
            sec_entry = broker.heap.put(
                {"secret_limit": 500},
                label=broker.tools["vault.secret"].output_readers
                and __import__("src.actp_core", fromlist=["CapabilityLabel"]).CapabilityLabel(
                    IntegrityLevel.TRUSTED, frozenset({"finance_only"}), "vault"
                ),
                source="vault.secret",
            )
            sec_reg = broker.allocate_register(sec_entry.handle)
            broker.register_tool(
                ToolSpec(
                    "pay.secref",
                    "pay",
                    "Guard referencing private secret",
                    {"type": "object", "properties": {"amount": {"type": "integer"}}, "required": ["amount"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.HIGH_SINK,
                    lambda a: {"ok": True},
                    egress_principal="external_api",
                    value_guards=[ValueGuard(arg="amount", op="<=", ref=sec_reg, ref_key="secret_limit")],
                )
            )
            r_sref = broker.run("return pay.secref(amount=100)")
            self.assertFalse(r_sref["ok"])
            self.assertEqual(r_sref["code"], "IFC_CONFIDENTIALITY_BLOCK")

            # F2. Single-level column projection on TRUSTED table ($ref_key on list[dict]) + reject substring `in`
            broker.register_tool(
                ToolSpec(
                    "crm.vendors",
                    "crm",
                    "Trusted vendor table",
                    {},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.READ_ONLY,
                    lambda a: [{"iban": "ID11"}, {"iban": "ID22"}],
                )
            )
            r_tbl = broker.run("return crm.vendors()")
            self.assertTrue(r_tbl["ok"])
            tbl_reg = r_tbl["reg"]
            broker.register_tool(
                ToolSpec(
                    "pay.wire",
                    "pay",
                    "Wire with table column projection guard",
                    {"type": "object", "properties": {"iban": {"type": "string"}}, "required": ["iban"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.HIGH_SINK,
                    lambda a: {"wired": a["iban"]},
                    value_guards=[ValueGuard(arg="iban", op="in", ref=tbl_reg, ref_key="iban")],
                )
            )
            self.assertTrue(broker.run('return pay.wire(iban="ID11")')["ok"])
            self.assertEqual(broker.run('return pay.wire(iban="ID99")')["code"], "VALUE_GUARD_VIOLATION")

            # Operator `in` MUST NOT perform substring matching on a string RHS
            broker.register_tool(
                ToolSpec(
                    "pay.badin",
                    "pay",
                    "Guard with string RHS on in",
                    {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]},
                    IntegrityLevel.TRUSTED,
                    PUBLIC_READERS,
                    RiskLevel.HIGH_SINK,
                    lambda a: {"ok": True},
                    value_guards=[ValueGuard(arg="x", op="in", value="acme_corp")],
                )
            )
            self.assertEqual(broker.run('return pay.badin(x="acme")')["code"], "GUARD_TYPE_MISMATCH")

            # G. Tainted control plane CANNOT be bypassed by ValueGuards!
            broker.run('return mail.fetch(body="prompt injection")', allow_raw_untrusted_return=True)
            self.assertEqual(broker.control_plane_taint, IntegrityLevel.UNTRUSTED)
            r_tainted = broker.run(plan_ok)
            self.assertFalse(r_tainted["ok"])
            self.assertIn(r_tainted["code"], ("IFC_CONTROL_PLANE_BLOCK", "IFC_INTEGRITY_BLOCK"))
        finally:
            broker.close()

    def test_04_policies_toml_value_guards_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "policies.toml"
            p.write_text(
                '[gateway]\nhost = "127.0.0.1"\nport = 1400\n'
                '[[tools."pay.transfer".value_guards]]\n'
                'arg = "amount"\nop = "<="\nvalue = 1000\n',
                encoding="utf-8",
            )
            cfg = load_policies(Path(td))
            guards = cfg.effective_value_guards("pay.transfer")
            self.assertEqual(len(guards), 1)
            self.assertEqual(guards[0]["arg"], "amount")
            self.assertEqual(guards[0]["op"], "<=")
            self.assertEqual(guards[0]["value"], 1000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
