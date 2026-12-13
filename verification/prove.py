"""Symbolic proof obligations for the model, not the Python interpreter."""

import z3 as z


def prove(name, claim):
    solver = z.Solver()
    solver.add(z.Not(claim))
    if solver.check() != z.unsat:
        raise RuntimeError(f"{name}: {solver.check()}")
    print("proved:", name)


# Induction over a sequence of arbitrary predicate decisions, one per row.
seq = z.SeqSort(z.IntSort())
prefix = z.Const("filtered_prefix", seq)
n, row, budget, scanned = z.Ints("matches row budget scanned")
accept = z.Bool("predicate")
materialized = z.If(accept, z.Concat(prefix, z.Unit(row)), prefix)
counter = z.If(accept, n + 1, n)
prove("empty input", z.Length(z.Empty(seq)) == 0)
prove(
    "filter/count induction",
    z.Implies(n == z.Length(prefix), z.Length(materialized) == counter),
)
prove(
    "same logical row charge",
    z.Implies(
        n == z.Length(prefix),
        (budget >= scanned + z.Length(materialized)) == (budget - scanned >= counter),
    ),
)


# A reader is arbitrary. Membership in the combined set is conjunction.
# Public denotes the universal set. Provenance is outside this algebra.
def combine(a, b):
    return (z.If(a[0] >= b[0], a[0], b[0]), z.And(a[1], b[1]))


def equal(a, b):
    return z.And(a[0] == b[0], a[1] == b[1])


a, b, c = [(z.Int(i), z.Bool(i + "Reader")) for i in "abc"]
ab = combine(a, b)
prove("associativity", equal(combine(ab, c), combine(a, combine(b, c))))
prove("commutativity", equal(ab, combine(b, a)))
prove("idempotence", equal(a, combine(a, a)))
prove("no reader expansion", z.Implies(ab[1], z.And(a[1], b[1])))
prove("integrity monotonicity", z.And(ab[0] >= a[0], ab[0] >= b[0]))
