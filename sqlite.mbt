///|
#external
priv type Db

///|
#external
priv type Stmt

///|
#borrow(path)
extern "C" fn db_open(path : Bytes, write : Bool) -> Db = "actp_open"

///|
extern "C" fn Db::valid(self : Db) -> Bool = "actp_valid"

///|
extern "C" fn Db::close(self : Db) -> Unit = "actp_close"

///|
#borrow(sql)
extern "C" fn Db::prepare(self : Db, sql : Bytes) -> Stmt = "actp_prepare"

///|
extern "C" fn Stmt::valid(self : Stmt) -> Bool = "actp_valid"

///|
extern "C" fn Stmt::close(self : Stmt) -> Unit = "actp_finalize"

///|
extern "C" fn Stmt::step(self : Stmt) -> Int32 = "actp_step"

///|
#borrow(v)
extern "C" fn Stmt::param(self : Stmt, i : Int32, v : Bytes) -> Int32 = "actp_param"

///|
extern "C" fn Stmt::column(self : Stmt) -> Bytes = "actp_column"

///|
async fn database(path : String, write : Bool) -> Db {
  for suffix in ["", "-wal", "-shm", "-journal"] {
    let mode = owned_mode(c_path(path + suffix))
    guard mode == -1 || (mode >> 12 == 8 && (mode & 0o022) == 0) else {
      fail("INVALID_DATABASE_PATH")
    }
  }
  if write && owned_mode(c_path(path)) == -1 {
    let f = @fs.open(
      path,
      mode=ReadWrite,
      permission=0o600,
      create_mode=OpenOrCreate,
    )
    f.close()
  }
  let db = db_open(c_path(path), write)
  guard db.valid() else { fail("DATABASE_OPEN") }
  errdefer db.close()
  db.exec("PRAGMA trusted_schema=OFF")
  db.exec("PRAGMA foreign_keys=ON")
  db
}

///|
fn Db::query(
  self : Db,
  sql : String,
  params~ : Array[String] = [],
) -> Array[String] raise {
  let stmt = self.prepare(c_path(sql))
  guard stmt.valid() else { fail("DATABASE_PREPARE") }
  defer stmt.close()
  for i, v in params {
    guard stmt.param(i + 1, @utf8.encode(v)) == 0 else { fail("DATABASE_BIND") }
  }
  let rows = []
  while true {
    match stmt.step() {
      100 => rows.push(@utf8.decode(stmt.column()))
      101 => break
      _ => fail("DATABASE_STEP")
    }
  }
  rows
}

///|
fn Db::exec(
  self : Db,
  sql : String,
  params~ : Array[String] = [],
) -> Unit raise {
  ignore(self.query(sql, params~))
}

///|
fn Db::init_registry(self : Db) -> Unit raise {
  self.exec(
    (
      #|CREATE TABLE IF NOT EXISTS sources (
      #|    source_id TEXT PRIMARY KEY,
      #|    name TEXT UNIQUE NOT NULL,
      #|    transport TEXT NOT NULL,
      #|    endpoint_url TEXT,
      #|    command_json TEXT,
      #|    status TEXT NOT NULL DEFAULT 'active',
      #|    created_at REAL NOT NULL,
      #|    updated_at REAL NOT NULL,
      #|    last_sync_rev INTEGER NOT NULL DEFAULT 0
      #|)
    ),
  )
  self.exec(
    (
      #|CREATE TABLE IF NOT EXISTS tools (
      #|    tool_name TEXT PRIMARY KEY,
      #|    source_id TEXT NOT NULL,
      #|    namespace TEXT NOT NULL,
      #|    raw_name TEXT NOT NULL,
      #|    summary TEXT NOT NULL,
      #|    input_schema_json TEXT NOT NULL,
      #|    schema_fingerprint TEXT NOT NULL,
      #|    risk_level TEXT NOT NULL,
      #|    integrity_level TEXT NOT NULL,
      #|    untrusted_metadata INTEGER NOT NULL DEFAULT 1,
      #|    added_rev INTEGER NOT NULL,
      #|    updated_rev INTEGER NOT NULL,
      #|    deleted INTEGER NOT NULL DEFAULT 0,
      #|    FOREIGN KEY (source_id) REFERENCES sources(source_id) ON DELETE CASCADE
      #|)
    ),
  )
  self.exec(
    (
      #|CREATE TABLE IF NOT EXISTS revisions (
      #|    rev INTEGER PRIMARY KEY AUTOINCREMENT,
      #|    timestamp REAL NOT NULL,
      #|    change_type TEXT NOT NULL,
      #|    summary_json TEXT NOT NULL
      #|)
    ),
  )
  self.exec(
    (
      #|CREATE TABLE IF NOT EXISTS approvals (
      #|    approval_id TEXT PRIMARY KEY,
      #|    principal_id TEXT NOT NULL,
      #|    session_id TEXT NOT NULL,
      #|    source_id TEXT NOT NULL,
      #|    tool_name TEXT NOT NULL,
      #|    canonical_args_hash TEXT NOT NULL,
      #|    canonical_args_json TEXT NOT NULL,
      #|    schema_fingerprint TEXT NOT NULL,
      #|    policy_revision TEXT NOT NULL,
      #|    status TEXT NOT NULL,
      #|    created_at REAL NOT NULL,
      #|    expires_at REAL NOT NULL,
      #|    decided_at REAL,
      #|    decided_by TEXT,
      #|    result_json TEXT,
      #|    error_text TEXT
      #|)
    ),
  )
  self.exec(
    (
      #|CREATE INDEX IF NOT EXISTS idx_approvals_lookup
      #|ON approvals(principal_id, session_id, source_id, tool_name, canonical_args_hash, status)
    ),
  )
  self.exec(
    (
      #|CREATE TABLE IF NOT EXISTS execution_journal (
      #|    journal_id TEXT PRIMARY KEY,
      #|    approval_id TEXT,
      #|    principal_id TEXT NOT NULL,
      #|    session_id TEXT NOT NULL,
      #|    tool_name TEXT NOT NULL,
      #|    canonical_args_hash TEXT NOT NULL,
      #|    state TEXT NOT NULL,
      #|    started_at REAL NOT NULL,
      #|    finished_at REAL,
      #|    note TEXT
      #|)
    ),
  )
  self.exec(
    (
      #|CREATE TABLE IF NOT EXISTS skill_sync_state (
      #|    namespace TEXT PRIMARY KEY,
      #|    last_synced_rev INTEGER NOT NULL,
      #|    skill_path TEXT NOT NULL,
      #|    content_hash TEXT NOT NULL,
      #|    approved_at REAL NOT NULL
      #|)
    ),
  )
  for
    (table, col, kind) in [
      ("approvals", "mode", "TEXT NOT NULL DEFAULT 'legacy'"),
      ("approvals", "reservation", "TEXT"),
      ("approvals", "reserved_at", "REAL"),
      ("tools", "autogate_ifc_json", "TEXT"),
      ("tools", "inferred_risk", "TEXT"),
      ("execution_journal", "owner_pid", "INTEGER"),
      ("execution_journal", "owner_host", "TEXT"),
    ] {
    if !self
      .query("SELECT name FROM pragma_table_info(?)", params=[table])
      .contains(col) {
      self.exec("ALTER TABLE " + table + " ADD COLUMN " + col + " " + kind)
      if col == "mode" {
        self.exec(
          "UPDATE approvals SET status='REJECTED' WHERE status IN ('PENDING','APPROVED')",
        )
      }
    }
  }
}
