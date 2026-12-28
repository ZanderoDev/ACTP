///|
priv struct Write {
  key : String
  undo : async (Json, Json) -> Unit
  args : Json
  result : Json
}

///|
async fn Broker::rollback(b : Broker, response : Json) -> Unit {
  let mut ok = true
  for i = b.journal.length() - 1; i >= 0; i = i - 1 {
    let w = b.journal[i]
    try {
      @async.with_timeout(10000, async fn() { (w.undo)(w.args, w.result) })
      b.cache.remove(w.key)
    } catch {
      _ => {
        ok = false
        b.pending[w.key] = true
      }
    }
  }
  obj(response)["rolled_back"] = @json.to_json(ok && !b.journal.is_empty())
}
