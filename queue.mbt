///|
extern "C" fn host_bytes() -> Bytes = "actp_hostname"

///|
extern "C" fn process_exists(pid : Int32) -> Bool = "actp_process_exists"

///|
extern "C" fn own_pid() -> Int32 = "getpid"

///|
fn use_queue(home : String) -> Bool raise {
  owned_mode(c_path(home + "/registry.db")) != -1 &&
  owned_mode(c_path(home + "/approvals.json")) == -1
}

///|
fn approval_key(
  mode : String,
  user : String,
  sid : String,
  source : String,
  name : String,
  fp : String,
  rev : String,
  args : Json,
) -> String {
  hash(canonical(@json.to_json((mode, user, sid, source, name, fp, rev, args))))
}

///|
fn Db::recover_queue(self : Db) -> Unit raise {
  let now = @env.now().to_double() / 1000
  self.exec(
    "UPDATE approvals SET status='UNKNOWN',error_text='Interrupted plan' WHERE status='APPROVED' AND reservation IS NOT NULL AND reserved_at<=?",
    params=[(now - 120).to_string()],
  )
  self.exec(
    "UPDATE approvals SET status='EXPIRED' WHERE status IN ('PENDING','APPROVED') AND reservation IS NULL AND expires_at<=?",
    params=[now.to_string()],
  )
  let host = @utf8.decode(host_bytes())
  for
    row in self.query(
      "SELECT json_array(journal_id,approval_id,owner_pid,owner_host,started_at) FROM execution_journal WHERE state='EXECUTING'",
    ) {
    let a = arr(parse_json(row))
    if a[2] is Number(_, ..) && integer(a[2]) > 0 && a[3] == js(host) {
      if process_exists(integer(a[2])) {
        continue
      }
    } else if a[4] is Number(ts, ..) && now - ts < 86400 {
      continue
    }
    self.exec(
      "UPDATE approvals SET status='UNKNOWN',error_text='Interrupted execution' WHERE status='EXECUTING' AND approval_id=?",
      params=[str(a[1])],
    )
    self.exec(
      "UPDATE execution_journal SET state='UNKNOWN',finished_at=?,note='Interrupted execution' WHERE journal_id=?",
      params=[now.to_string(), str(a[0])],
    )
  }
}

///|
fn Db::queue(self : Db) -> Map[String, Json] raise {
  let result : Map[String, Json] = Map([])
  let sql =
    #|SELECT json_array(approval_id,principal_id,session_id,source_id,tool_name,schema_fingerprint,policy_revision,
    #|canonical_args_json,mode,status,expires_at*1000,reservation,canonical_args_hash) FROM approvals ORDER BY created_at
  for row in self.query(sql) {
    let a = arr(parse_json(row))
    let args = parse_json(str(a[7]))
    guard hash(str(a[7])) == str(a[12]) else { fail("INVALID_APPROVAL") }
    let digest = approval_key(
      str(a[8]),
      str(a[1]),
      str(a[2]),
      str(a[3]),
      str(a[4]),
      str(a[5]),
      str(a[6]),
      args,
    )
    result[str(a[0])] = {
      "principal": a[1],
      "session_id": a[2],
      "source_id": a[3],
      "tool": a[4],
      "schema_fingerprint": a[5],
      "policy_revision": a[6],
      "args": args,
      "mode": a[8],
      "status": a[9],
      "expiry": a[10],
      "reservation": a[11],
      "digest": js(digest),
    }
  }
  result
}

///|
async fn queue_update(
  home : String,
  change : (Map[String, Json]) -> Json raise,
) -> Json {
  let db = database(home + "/registry.db", true)
  defer db.close()
  db.exec("BEGIN IMMEDIATE")
  db.init_registry()
  db.recover_queue()
  let records = db.queue()
  let prior = Map([])
  for id, v in records {
    prior[id] = text(v, "status")
  }
  let result = change(records)
  let now = (@env.now().to_double() / 1000).to_string()
  for id, v in records {
    let status = text(v, "status")
    if prior.get(id) == Some(status) {
      continue
    }
    let name = text(v, "tool")
    let source = text(v, "source_id")
    let fp = text(v, "schema_fingerprint")
    if status == "PENDING" || status == "EXECUTING" {
      guard db
        .query(
          "SELECT tool_name FROM tools WHERE source_id=? AND tool_name=? AND schema_fingerprint=? AND deleted=0",
          params=[source, name, fp],
        )
        .length() ==
        1 else {
        fail("REGISTRY_CHANGED")
      }
    }
    if !prior.contains(id) {
      guard status == "PENDING" && field(v, "expiry") is Number(exp, ..) else {
        fail("INVALID_APPROVAL")
      }
      let args = canonical(field(v, "args"))
      db.exec(
        "INSERT INTO approvals(approval_id,principal_id,session_id,source_id,tool_name,canonical_args_hash,canonical_args_json,schema_fingerprint,policy_revision,status,created_at,expires_at,mode) VALUES(?,?,?,?,?,?,?,?,?,'PENDING',?,?,?)",
        params=[
          id,
          text(v, "principal"),
          text(v, "session_id"),
          source,
          name,
          hash(args),
          args,
          fp,
          text(v, "policy_revision"),
          now,
          (exp / 1000).to_string(),
          text(v, "mode"),
        ],
      )
      continue
    }
    let final_state = if status == "EXECUTED" { "CONSUMED" } else { status }
    guard field(v, "reservation") is Null else { fail("APPROVAL_IN_PROGRESS") }
    db.exec(
      "UPDATE approvals SET status=?,reservation=NULL,reserved_at=NULL WHERE approval_id=?",
      params=[final_state, id],
    )
    if status == "EXECUTING" {
      db.exec(
        "INSERT INTO execution_journal(journal_id,approval_id,principal_id,session_id,tool_name,canonical_args_hash,state,started_at,owner_pid,owner_host) SELECT ?,approval_id,principal_id,session_id,tool_name,canonical_args_hash,'EXECUTING',?,?,? FROM approvals WHERE approval_id=?",
        params=[
          "jr_" + random_id(),
          now,
          own_pid().to_string(),
          @utf8.decode(host_bytes()),
          id,
        ],
      )
    } else if prior[id] == "EXECUTING" {
      db.exec(
        "UPDATE execution_journal SET state=?,finished_at=? WHERE approval_id=? AND state='EXECUTING'",
        params=[final_state, now, id],
      )
      guard db.query("SELECT changes()") == ["1"] else {
        fail("INVALID_JOURNAL")
      }
    } else {
      db.exec(
        "UPDATE approvals SET decided_at=?,decided_by='local_user' WHERE approval_id=?",
        params=[now, id],
      )
    }
  }
  db.exec("COMMIT")
  result
}

///|
async fn Broker::reserve(b : Broker, id : String) -> Unit {
  let db = database(b.home + "/registry.db", true)
  defer db.close()
  db.exec("BEGIN IMMEDIATE")
  db.init_registry()
  db.recover_queue()
  let nonce = random_id()
  let sid = session_id(
    b.caller,
    if b.scope == "" {
      "default"
    } else {
      b.scope
    },
  )
  let rev = hash(ascii_json(canonical(field(b.policy, "$toml"))))[:16].to_owned()
  let sql =
    #|SELECT a.tool_name FROM approvals a JOIN tools t ON a.tool_name=t.tool_name
    #|AND a.schema_fingerprint=t.schema_fingerprint AND a.source_id=t.source_id
    #|WHERE t.deleted=0 AND a.approval_id=? AND a.mode='native' AND a.status='APPROVED'
    #|AND a.principal_id=? AND a.session_id=? AND a.policy_revision=? AND a.reservation IS NULL
  guard db.query(sql, params=[id, b.caller, sid, rev]) is [name] &&
    b.tools.get(name) is Some(tool) &&
    tool.risk == 2 else {
    fail("INVALID_APPROVAL")
  }
  db.exec(
    "UPDATE approvals SET reservation=?,reserved_at=? WHERE approval_id=?",
    params=[nonce, (@env.now().to_double() / 1000).to_string(), id],
  )
  db.exec("COMMIT")
  b.reservation = nonce
}

///|
async fn Broker::release_reservation(b : Broker, id : String) -> Unit {
  if b.reservation == "" {
    return
  }
  let nonce = b.reservation
  b.reservation = ""
  let db = database(b.home + "/registry.db", true)
  defer db.close()
  db.exec(
    "UPDATE approvals SET reservation=NULL,reserved_at=NULL WHERE approval_id=? AND reservation=? AND status='APPROVED'",
    params=[id, nonce],
  )
}
