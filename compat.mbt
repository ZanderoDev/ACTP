///|
fn compat_result(out : Json) -> Json raise {
  let failed = field(out, "isError") is True
  if field(out, "content") is Array(items) &&
    items.iter().all(x => field(x, "type") is String(_)) {
    let result : Json = {
      "content": Json::array(items),
      "isError": Json::boolean(failed),
    }
    if field(out, "structuredContent") is Object(data) {
      obj(result)["structuredContent"] = Json::object(data)
    }
    if failed {
      obj(result)["_meta"] = { "actp/errorCode": "UPSTREAM_TOOL_ERROR" }
    }
    return result
  }
  {
    "content": [{ "type": "text", "text": js(out.stringify()) }],
    "structuredContent": if out is Object(_) {
      out
    } else {
      { "result": out }
    },
    "isError": Json::boolean(failed),
  }
}

///|
async fn Broker::compat(b : Broker, name : String, args : Json) -> Json {
  guard b.tools.get(name) is Some(tool) else { fail("UNKNOWN_TOOL") }
  ignore(obj(args))
  validate(tool.schema, args, 0)
  b.guard_args(tool.guards, args)
  let ns = name.split(".").next().unwrap_or("").to_owned()
  let entry = field(b.snapshot, ns)
  let tools = arr(field(entry, "tools"))
  guard tools.filter(t => ns + "." + tool_alias(text(t, "name")) == name)
    is [raw] else {
    fail("UNKNOWN_TOOL")
  }
  let id = if tool.risk == 2 {
    b.claim(name, args, "", true) catch {
      Fault("APPROVAL_REQUIRED") =>
        return mcp_result({
          "ok": false,
          "code": "APPROVAL_REQUIRED",
          "approval_id": js(b.requested),
          "tool": js(name),
        })
      e => raise e
    }
  } else {
    ""
  }
  let out = invoke_bound(field(entry, "target"), raw, args) catch {
    Fault("SECURITY_RUG_PULL_DETECTED") => {
      b.finish(id, "FAILED")
      fail("SECURITY_RUG_PULL_DETECTED")
    }
    _ => {
      b.finish(id, "UNKNOWN")
      return mcp_result({
        "ok": false,
        "code": js(
          if tool.risk == 0 {
            "UPSTREAM_UNAVAILABLE"
          } else {
            "EXECUTION_OUTCOME_UNKNOWN"
          },
        ),
        "approval_id": js(id),
      })
    }
  }
  b.finish(
    id,
    if field(out, "isError") is True {
      "FAILED"
    } else {
      "EXECUTED"
    },
  )
  compat_result(out)
}
