// Local test harness only. A callback is an RPC to a unittest fixture, never
// a subprocess, shell command or external tool selected by a plan.

///|
fn string(v : Json, k : String, fallback~ : String = "") -> String {
  if field(v, k) is String(s) {
    s
  } else {
    fallback
  }
}

///|
async fn receive() -> Json {
  guard @stdio.stdin.read_until(b"\n") is Some(line) else { fail("EOF") }
  @json.parse(
    @utf8.decode(line),
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  )
}

///|
async fn send(value : Json) -> Unit {
  @stdio.stdout.text.write_string(value.stringify() + "\n")
}

///|
async fn callback(name : String, args : Json) -> Json {
  send({ "callback": Json::string(name), "args": args })
  let result = receive()
  guard field(result, "ok") is True else { fail("fixture error") }
  field(result, "value")
}

///|
async fn dispatch(b : @actp.Broker, row : Json) -> Json {
  let name = string(row, "name")
  let schema = field(row, "schema")
  let value = field(row, "value")
  let guards = if field(row, "guards") is Array(a) { a } else { [] }
  match string(row, "op") {
    "regex_size" => @json.to_json(@actp.regex_size(name))
    "template" => {
      guard value is Object(m) else { fail("invalid fixture") }
      Json::string(@actp.safe_template_render(name, m))
    }
    "fields" => @actp.extract_fields(value, schema)
    "alias" => Json::string(@actp.tool_alias(name))
    "policy" => @actp.parse_policy(name)
    "rule" => @actp.effective_rule(value, name, Json::empty_object())
    "merge" =>
      Json::string(
        @actp.merge_client(
          name == "codex",
          string(row, "original"),
          string(row, "snippet"),
        ),
      )
    "redact" => @actp.redact_sensitive(value)
    "authenticate" =>
      Json::string(@actp.authenticate(name, string(row, "header"), "native"))
    "active_key" => Json::string(@actp.active_key_id(name))
    "key_ids" => @json.to_json(@actp.key_ids(name))
    "rotate" => Json::string(@actp.rotate_key(name))
    "derive" => {
      let id = if field(row, "kid") is String(k) { Some(k) } else { None }
      let (kid, bytes) = @actp.derive_secret(
        name,
        string(row, "gateway"),
        string(row, "principal"),
        string(row, "session"),
        purpose=string(row, "purpose"),
        key_id?=id,
      )
      [Json::string(kid), Json::string(@hex.encode(bytes))]
    }
    "sign" =>
      @json.to_json(
        @actp.sign_record(name, string(row, "purpose"), string(row, "data")),
      )
    "verify" =>
      Json::boolean(
        @actp.verify_record(
          name,
          string(row, "purpose"),
          string(row, "data"),
          string(row, "kid"),
          string(row, "sig"),
        ),
      )
    "taint" => @json.to_json(b.control_plane_taint())
    "put" => {
      guard field(row, "readers") is Array(rs) else { fail("invalid readers") }
      let readers = rs.map(r => if r is String(s) { s } else { "" })
      Json::string(
        b.put(value, {
          level: int(row, "integrity", 0),
          readers,
          provenance: name,
        }),
      )
    }
    "allocate" => Json::string(b.allocate_register(name))
    "normalize" => @actp.normalize_input_schema(schema)
    "validate" => {
      @actp.validate_object_against_schema(schema, value)
      true
    }
    "validate_regex" => {
      @actp.validate_safe_regex(name)
      true
    }
    "regex" =>
      Json::boolean(@actp.linear_regex_search(name, string(row, "value")))
    "autogate" => @actp.autogate_infer_policy(value)
    "guards" => {
      b.evaluate_value_guards(guards, value)
      true
    }
    "tiered" => {
      let (v, m) = @actp.tiered_q_extract(value, schema)
      [v, m]
    }
    "extract" => @actp.default_q_llm_extractor(value, schema)
    "validate_q" => @actp.validate_q_extract_output(value, schema)
    "approve" => Json::string(b.issue_approval(name, value))
    "find" =>
      b.find(
        name,
        k=int(row, "k", 5),
        detail=string(row, "detail", fallback="compact"),
        ns_filter=string(row, "ns"),
      )
    "register" => {
      let readers = if field(row, "readers") is Array(a) {
        a.map(r => if r is String(s) { s } else { "" })
      } else {
        ["*"]
      }
      let undo : (async (Json, Json) -> Unit)? = if field(row, "undo") is True {
        Some(async fn(a, result) {
          ignore(callback("undo:" + name, [a, result]))
        })
      } else {
        None
      }
      b.register(
        name,
        async fn(args) { callback(name, args) },
        schema~,
        summary=string(row, "summary"),
        risk=int(row, "risk", 0),
        integrity=int(row, "integrity", 0),
        readers~,
        egress=string(row, "egress", fallback="internal_ops"),
        allow_overwrite=field(row, "overwrite") is True,
        untrusted_metadata=field(row, "untrusted") is True,
        guards~,
        compensate?=undo,
        return_type=string(row, "return_type", fallback="obj"),
      )
      true
    }
    "run" =>
      b.run(
        name,
        approval=string(row, "approval"),
        rollback_on_error=field(row, "rollback") is True,
        allow_raw_untrusted_return=field(row, "raw") is True,
        idempotency_scope=string(row, "scope", fallback="default"),
      )
    _ => fail("UNKNOWN_FIXTURE")
  }
}

///|
async fn stream_fixtures() -> Unit {
  let mut b = fixture(Json::empty_object())
  defer b.close()
  while true {
    let row = receive()
    let op = string(row, "op")
    if op == "close" {
      return
    }
    if op == "open" {
      b.close()
      b = fixture(row)
      send({ "value": true })
      continue
    }
    let value = dispatch(b, row) catch {
      @actp.Diagnostic(code, detail) => {
        send({ "error": Json::string(code), "message": Json::string(detail) })
        continue
      }
      @actp.Fault(code) => {
        send({ "error": Json::string(code) })
        continue
      }
      e => {
        send({ "exception": Json::string(e.to_string()) })
        continue
      }
    }
    send({ "value": value })
  }
}
