// The lock is released by the OS on process exit. Inspecting a journal
// must never mark a live writer as interrupted.

///|
async fn execution_lock(home : String, digest : String) -> @fs.File {
  @fs.mkdir(home, permission=0o700, recursive=true, allow_existing=true)
  @fs.open(
    home + "/execution-" + hash(digest) + ".lock",
    mode=ReadWrite,
    create_mode=OpenOrCreate,
    permission=0o600,
  )
}

///|
async fn recover_approvals(home : String) -> Unit {
  if use_queue(home) {
    ignore(update(home, "approvals", _ => true))
    return
  }
  for id, entry in obj(read_state(home, "approvals")) {
    if text(entry, "status") != "EXECUTING" {
      continue
    }
    let digest = text(entry, "digest")
    let lock = execution_lock(home, digest)
    defer lock.close()
    if !lock.try_lock(Exclusive) {
      continue
    }
    ignore(
      update(home, "approvals", m => {
        if m.get(id) is Some(current) &&
          text(current, "status") == "EXECUTING" &&
          text(current, "digest") == digest {
          obj(current)["status"] = "UNKNOWN"
          obj(current)["finished_at_ms"] = Json::number(@env.now().to_double())
        }
        true
      }),
    )
  }
}

///|
fn Broker::release_execution(b : Broker) -> Unit {
  if b.execution is Some(lock) {
    lock.close()
    b.execution = None
  }
}
