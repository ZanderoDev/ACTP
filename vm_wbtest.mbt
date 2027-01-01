///|
async test "convergence cannot shed stop labels and checks fuel before evaluation" {
  let b = Broker::new()
  defer b.close()
  let vm = FuelBoundedAlgebraicVM::new(b)
  let initial : Value = { data: 0, label: trusted(), }
  let mut checks = 0
  async fn stop(_ : FuelBoundedAlgebraicVM, state : Value) -> Value {
    @async.pause()
    checks += 1
    {
      data: Json::boolean(integer(state.data) == 3),
      label: { level: 2, readers: ["ops"], provenance: "predicate", },
    }
  }
  async fn advance(
    child : FuelBoundedAlgebraicVM,
    _ : Value,
    i : Int32,
  ) -> Value {
    @async.pause()
    assert_eq(child.current_pc().level, 2)
    { data: @json.to_json(i), label: trusted(), }
  }
  for limit in [-1, 0, 65] {
    let result = try {
      ignore(vm.converge(initial, advance, stop, max_fuel=limit))
      ""
    } catch {
      Fault(c) => c
      e => raise e
    }
    assert_eq(result, "FUEL_BUDGET_VIOLATION")
  }
  assert_eq(checks, 0)
  for limit in [1, 3, 4, 64] {
    checks = 0
    let (v, n, done) = vm.converge(initial, advance, stop, max_fuel=limit)
    assert_eq(n, limit.min(3))
    assert_eq(checks, n + 1)
    assert_eq(done, limit >= 3)
    assert_eq(v.label.level, 2)
    assert_eq(v.label.readers, ["ops"])
  }
  assert_eq(vm.current_pc().level, 0)
}

///|
async test "VM refuses confidential and untrusted control even without arguments" {
  let b = Broker::new()
  defer b.close()
  let vm = FuelBoundedAlgebraicVM::new(b)
  let mut calls = 0
  b.register(
    "sink.write",
    async fn(_) {
      @async.pause()
      calls += 1
      1
    },
    risk=2,
    integrity=0,
  )
  async fn invoke(child : FuelBoundedAlgebraicVM) -> Value {
    child.call_tool("sink.write", Map([]))
  }
  async fn forbidden(_ : FuelBoundedAlgebraicVM) -> Value {
    @async.pause()
    fail("WRONG_BRANCH")
  }
  for
    (readers, expected) in [
      (["ops"], "IFC_IMPLICIT_CONTROL_FLOW_LEAK"),
      (["*"], "IFC_IMPLICIT_INTEGRITY_BLOCK"),
    ] {
    let cond : Value = {
      data: false,
      label: { level: 2, readers, provenance: "input", },
    }
    let code = try {
      ignore(vm.branch(cond, forbidden, invoke))
      ""
    } catch {
      Fault(c) => c
      e => raise e
    }
    assert_eq(code, expected)
    assert_eq(vm.current_pc().level, 0)
  }
  assert_eq(calls, 0)
  ignore(vm.branch({ data: true, label: trusted(), }, invoke, forbidden))
  assert_eq(calls, 1)
}

///|
async test "concept-only and schema-only search, stable ties and no results" {
  let b = Broker::new()
  defer b.close()
  for name in ["aa.other", "aa.next", "zz.stripe", "zz.k8s", "zz.getInvoice"] {
    b.register(
      name,
      async fn(_) {
        @async.pause()
        1
      },
      schema=if name == "aa.other" {
        { "properties": { "color": { "enum": ["vermilion"] } } }
      } else {
        Json::empty_object()
      },
    )
  }
  let index = b.sgie_index()
  assert_eq(index.search("helm", k=1), ["zz.k8s"])
  assert_eq(index.search("vermilion", k=1), ["aa.other"])
  assert_eq(index.search("invoice", k=1), ["zz.getInvoice"])
  assert_eq(index.search("", k=2), ["zz.k8s", "aa.next"])
  assert_eq(index.search("a", k=0), [])
}

///|
test "append-only history charges latest delta once" {
  let steps = [(10, 50), (20, 100)]
  let t = simulate_append_only_conversation(200, steps, 30, true)
  let m = make_run_metrics("actp", "fixture", "estimate", t)
  assert_eq(
    (m.total_uncached_in, m.total_cached_in, m.total_output),
    (380, 460, 60),
  )
  assert_eq(m.effective_cost, 726.0)
  assert_eq(
    compute_effective_cost(
      simulate_append_only_conversation(200, steps, 30, false),
    ),
    1140.0,
  )
  assert_eq(
    compute_effective_cost(simulate_append_only_conversation(1, [], 2, true)),
    11.0,
  )
}
