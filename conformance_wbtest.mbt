///|
async test "reference vectors" {
  let vectors = parse_json(@fs.read_text("conformance/cases.json"))
  let rows = field(vectors, "rows")
  for fuse in [false, true] {
    for vector in arr(field(vectors, "cases")) {
      let a = arr(vector)
      let b = Broker::new(fuse~, strict_types=fuse)
      b.register(
        "logs.query",
        async fn(_) {
          @async.pause()
          rows
        },
        integrity=0,
      )
      let result = b.run(str(a[1]))
      assert_true(field(result, "ok") is True)
      if field(result, "val") != a[2] {
        println(display(a[0]) + " " + result.stringify())
        assert_true(false)
      }
    }
  }
}

///|
async test "numeric and type boundaries" {
  let b = Broker::new()
  for
    plan in [
      "return [9007199254740993] | filter(x > 9007199254740992.0) | count()", "return [{'x':-2},{'x':0}] | filter(x in [-2.0,-1]) | count()",
    ] {
    let result = b.run(plan)
    assert_eq(field(result, "val").stringify(), "1")
  }
  for
    plan in [
      "return -True", "return --2", "return -1e999", "return [True,'True'] | group_count('x')",
      "return [None,'None'] | group_count('x')",
    ] {
    assert_true(field(b.run(plan), "ok") is False)
  }
}

///|
async test "taint and access" {
  let b = Broker::new()
  b.register("web.read", async fn(_) {
    @async.pause()
    "error"
  })
  b.register(
    "secret.read",
    async fn(_) {
      @async.pause()
      "hidden"
    },
    readers=["admin"],
  )
  assert_true(field(b.run("return web.read()"), "mode") is String("ref"))
  assert_true(
    field(b.run("return q_extract(cap('$0'),schema={'alert':'bool'})"), "val")
    is Object(_),
  )
  assert_true(field(b.run("return secret.read()"), "ok") is False)
}

///|
async test "differential plans with and without planner" {
  let vectors = arr(parse_json(@fs.read_text("conformance/differential.json")))
  for fuse in [false, true] {
    let b = Broker::new(fuse~, strict_types=fuse)
    for vector in vectors {
      let a = arr(vector)
      let result = b.run(str(a[0]))
      assert_true(field(result, "val") == a[1])
    }
  }
}
