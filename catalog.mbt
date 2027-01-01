///|
fn Db::catalog(self : Db) -> Map[String, Json] raise {
  let state = Map([])
  let log = Map([])
  state["$rev"] = parse_json(
    self.query("SELECT coalesce(max(rev),0) FROM revisions")[0],
  )
  state["$changes"] = Json::object(log)
  for
    row in self.query(
      "SELECT json_array(name,endpoint_url,command_json,source_id) FROM sources WHERE status='active' ORDER BY name",
    ) {
    let a = arr(parse_json(row))
    let ns = str(a[0])
    guard valid_namespace(ns) else { fail("INVALID_NAMESPACE") }
    state[ns] = {
      "target": if a[1] is Null {
        parse_json(str(a[2]))
      } else {
        a[1]
      },
      "tools": [],
      "source_id": a[3],
    }
  }
  let extra = self.query("SELECT name FROM pragma_table_info('tools')")
  let raw = if extra.contains("moon_tool") { "moon_tool" } else { "NULL" }
  let risk = if extra.contains("inferred_risk") {
    "inferred_risk"
  } else {
    "NULL"
  }
  let ifc = if extra.contains("autogate_ifc_json") {
    "autogate_ifc_json"
  } else {
    "NULL"
  }
  let sql = "SELECT json_array(namespace,tool_name,raw_name,summary,input_schema_json,added_rev,updated_rev,deleted," +
    raw +
    "," +
    risk +
    "," +
    ifc +
    ",risk_level) FROM tools ORDER BY tool_name"
  for row in self.query(sql) {
    let a = arr(parse_json(row))
    let ns = str(a[0])
    let name = str(a[1])
    let deleted = integer(a[7]) != 0
    log[name] = {
      "namespace": a[0],
      "added_rev": a[5],
      "updated_rev": a[6],
      "deleted": Json::boolean(deleted),
    }
    if deleted {
      continue
    }
    guard state.get(ns) is Some(src) && name == ns + "." + tool_alias(str(a[2])) else {
      fail("INVALID_REGISTRY")
    }
    let schema = parse_json(str(a[4]))
    let saved = if a[8] is String(s) { parse_json(s) } else { @json.null }
    let t : Json = if field(saved, "name") == a[2] &&
      text(saved, "description") == str(a[3]) &&
      normal_schema(saved) == schema {
      saved
    } else {
      {
        "name": a[2],
        "description": a[3],
        "inputSchema": schema,
        "$legacy_risk": if a[9] is Null {
          js("HIGH_SINK")
        } else {
          a[9]
        },
        "$legacy_ifc": if a[10] is String(s) {
          parse_json(s)
        } else {
          @json.null
        },
      }
    }
    arr(field(src, "tools")).push(t)
  }
  state
}

///|
fn Db::save_namespace(
  self : Db,
  ns : String,
  entry : Json,
  policy : Json,
) -> Unit raise {
  let ids = self.query("SELECT source_id FROM sources WHERE name=?", params=[ns])
  let mut id = ids.get(0).unwrap_or("src_" + random_id()[:12].to_owned())
  if !ids.is_empty() && !(entry is Null) {
    let old = arr(
      parse_json(
        self.query(
          "SELECT json_array(status,endpoint_url,command_json) FROM sources WHERE source_id=?",
          params=[id],
        )[0],
      ),
    )
    let prev = if old[1] is Null { parse_json(str(old[2])) } else { old[1] }
    if prev != field(entry, "target") || old[0] != js("active") {
      let fresh = "src_" + random_id()[:24].to_owned()
      self.exec("PRAGMA defer_foreign_keys=ON")
      self.exec("UPDATE sources SET source_id=? WHERE source_id=?", params=[
        fresh, id,
      ])
      self.exec("UPDATE tools SET source_id=? WHERE source_id=?", params=[
        fresh, id,
      ])
      self.exec(
        "UPDATE approvals SET status='REJECTED' WHERE source_id=? AND status IN ('PENDING','APPROVED')",
        params=[id],
      )
      id = fresh
    }
  }
  let now = (@env.now().to_double() / 1000).to_string()
  let summary : Json = { "namespace": js(ns), "source_id": js(id) }
  self.exec(
    "INSERT INTO revisions(timestamp,change_type,summary_json) VALUES(?,?,?)",
    params=[
      now,
      if entry is Null {
        "unbind"
      } else {
        "bind"
      },
      summary.stringify(),
    ],
  )
  let rev = self.query("SELECT last_insert_rowid()")[0]
  if entry is Null {
    self.exec(
      "UPDATE approvals SET status='REJECTED' WHERE source_id=? AND status IN ('APPROVED','PENDING')",
      params=[id],
    )
    self.exec(
      "UPDATE sources SET status='unbound',updated_at=?,last_sync_rev=? WHERE source_id=?",
      params=[now, rev, id],
    )
    self.exec(
      "UPDATE tools SET deleted=1,updated_rev=? WHERE source_id=? AND deleted=0",
      params=[rev, id],
    )
    return
  }
  let target = field(entry, "target")
  let http = target is String(_)
  let upsert =
    #|INSERT INTO sources(source_id,name,transport,endpoint_url,command_json,status,created_at,updated_at,last_sync_rev)
    #|VALUES(?,?,?,nullif(?,''),nullif(?,''),'active',?,?,?)
    #|ON CONFLICT(source_id) DO UPDATE SET transport=excluded.transport,endpoint_url=excluded.endpoint_url,
    #|command_json=excluded.command_json,status='active',updated_at=excluded.updated_at,last_sync_rev=excluded.last_sync_rev
  self.exec(upsert, params=[
    id,
    ns,
    if http {
      "http"
    } else {
      "stdio"
    },
    if http {
      str(target)
    } else {
      ""
    },
    if http {
      ""
    } else {
      target.stringify()
    },
    now,
    now,
    rev,
  ])
  let names : Map[String, Bool] = Map([])
  for t in arr(field(entry, "tools")) {
    let raw = str(field(t, "name"))
    let name = ns + "." + tool_alias(raw)
    guard !names.contains(name) else { fail("INVALID_TOOL") }
    names[name] = true
    let schema = canonical(normal_schema(t))
    self.exec(
      "UPDATE approvals SET status='REJECTED' WHERE source_id=? AND tool_name=? AND status IN ('APPROVED','PENDING') AND (schema_fingerprint!=? OR EXISTS(SELECT 1 FROM tools WHERE tool_name=? AND raw_name!=?))",
      params=[id, name, hash(schema), name, raw],
    )
    let (risk, restricted) = infer_risk(ns + "." + raw, t)
    let ifc : Json = {
      "output_readers": if restricted {
        ["internal_restricted"]
      } else {
        ["*"]
      },
      "egress_principal": "EXTERNAL_UNVERIFIED",
    }
    let rule = effective_rule(policy, name, t)
    let sql =
      #|INSERT INTO tools(tool_name,source_id,namespace,raw_name,summary,input_schema_json,schema_fingerprint,risk_level,
      #|inferred_risk,autogate_ifc_json,integrity_level,added_rev,updated_rev,moon_tool)
      #|VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      #|ON CONFLICT(tool_name) DO UPDATE SET raw_name=excluded.raw_name,summary=excluded.summary,input_schema_json=excluded.input_schema_json,
      #|schema_fingerprint=excluded.schema_fingerprint,risk_level=excluded.risk_level,inferred_risk=excluded.inferred_risk,
      #|autogate_ifc_json=excluded.autogate_ifc_json,integrity_level=excluded.integrity_level,moon_tool=excluded.moon_tool,
      #|added_rev=CASE WHEN deleted THEN excluded.added_rev ELSE added_rev END,updated_rev=excluded.updated_rev,deleted=0
      #|WHERE deleted OR moon_tool IS NOT excluded.moon_tool OR risk_level!=excluded.risk_level OR integrity_level!=excluded.integrity_level
    self.exec(sql, params=[
      name,
      id,
      ns,
      raw,
      text(t, "description"),
      schema,
      hash(schema),
      text(rule, "risk", fallback="HIGH_SINK"),
      risk,
      canonical(ifc),
      text(
        field(field(policy, "$toml"), "defaults"),
        "default_integrity",
        fallback="UNTRUSTED",
      ),
      rev,
      rev,
      canonical(t),
    ])
  }
  for
    name in self.query(
      "SELECT tool_name FROM tools WHERE source_id=? AND deleted=0",
      params=[id],
    ) {
    if !names.contains(name) {
      self.exec(
        "UPDATE approvals SET status='REJECTED' WHERE source_id=? AND tool_name=? AND status IN ('APPROVED','PENDING')",
        params=[id, name],
      )
      self.exec("UPDATE tools SET deleted=1,updated_rev=? WHERE tool_name=?", params=[
        rev, name,
      ])
    }
  }
}

///|
async fn catalog_update(
  home : String,
  change : (Map[String, Json]) -> Json raise,
) -> Json {
  let path = home + "/registry.db"
  let policy = read_policy(home)
  let db = database(path, true)
  defer db.close()
  db.exec("PRAGMA journal_mode=WAL")
  db.exec("BEGIN IMMEDIATE")
  db.init_registry()
  if !db
    .query("SELECT name FROM pragma_table_info('tools')")
    .contains("moon_tool") {
    db.exec("ALTER TABLE tools ADD COLUMN moon_tool TEXT")
  }
  let before = db.catalog()
  let state = obj(parse_json(Json::object(before).stringify()))
  let value = change(state)
  for ns, entry in state {
    if ns.has_prefix("$") {
      continue
    }
    let old = before.get(ns).unwrap_or(@json.null)
    if field(old, "target") != field(entry, "target") ||
      catalog_tools(old) != catalog_tools(entry) {
      db.save_namespace(ns, entry, policy)
    }
  }
  for ns, _ in before {
    if !ns.has_prefix("$") && !state.contains(ns) {
      db.save_namespace(ns, @json.null, policy)
    }
  }
  db.exec("COMMIT")
  value
}

///|
fn catalog_tools(entry : Json) -> Array[String] raise {
  if entry is Null {
    return []
  }
  let tools = arr(field(entry, "tools")).map(canonical)
  tools.sort()
  tools
}

// Removing a pre-migration source must also work when its old name is no longer accepted.

///|
pub async fn remove_catalog_source(home : String, name : String) -> Json {
  guard owned_mode(c_path(home + "/bindings.json")) == -1 else {
    fail("AMBIGUOUS_REGISTRY")
  }
  let db = database(home + "/registry.db", true)
  defer db.close()
  db.exec("BEGIN IMMEDIATE")
  db.init_registry()
  guard !db
    .query("SELECT source_id FROM sources WHERE name=? AND status='active'", params=[
      name,
    ])
    .is_empty() else {
    fail("UNKNOWN_NAMESPACE")
  }
  db.save_namespace(name, @json.null, @json.null)
  db.exec("COMMIT")
  { "ok": true }
}
