///|
async test "compiler, metrics, aliases and indexed views" {
  let b = Broker::new()
  defer b.close()
  let p = compile_plan("x='error';return q_extract(x,schema={'flag':'bool'})")
  assert_eq(p.length(), 2)
  let result = b.execute_plan(p)
  assert_eq(text(result, "reg"), "$0")
  assert_eq(b.resolve_handle("$0"), text(result, "cap"))
  ignore(b.run("return bad"))
  let metrics = b.metrics()
  assert_eq(integer(field(metrics, "plans_compiled")), 2)
  assert_eq(integer(field(metrics, "preflight_rejects")), 1)
  assert_eq(integer(field(metrics, "q_extract_calls")), 1)
  assert_eq(
    integer(field(metrics, "q_extract_input_tokens")),
    60 + estimate_tokens(js("error")) + estimate_tokens({ "flag": "bool" }),
  )
  let view = IndexedView::new("parent", [{ "x": 3 }, { "x": 1 }, { "x": 2 }])
  let sorted = view.sort_by("x").slice_view(0, end=-1)
  assert_eq(sorted.length(), 2)
  assert_eq(integer(field(sorted.first(), "x")), 1)
  assert_eq(integer(field(view.first(), "x")), 3)
  assert_eq(sorted.view_cid("select"), "2ed29535232e914f2d9248330efa91d1")
  assert_eq(
    view.filter_pred(x => field(x, "x") == @json.to_json(2)).materialize(),
    [({ "x": 2 } : Json)],
  )
}
