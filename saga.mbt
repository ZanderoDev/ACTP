///|
priv struct Write {
  name : String
  key : String
  undo : async (Json, Json) -> Unit
  args : Json
  result : Json
}

///|
async fn Broker::rollback(b : Broker, response : Json) -> Unit {
  let rolled : Array[String] = []
  let errors : Array[String] = []
  for i = b.journal.length() - 1; i >= 0; i = i - 1 {
    let w = b.journal[i]
    try {
      @async.with_timeout(10000, async fn() { (w.undo)(w.args, w.result) })
      b.cache.remove(w.key)
      b.unavailable.remove(w.key)
      rolled.push(w.name)
    } catch {
      _ => {
        errors.push(w.name + ":Error")
        b.pending[w.key] = true
      }
    }
  }
  obj(response)["rolled_back"] = @json.to_json(rolled)
  if !errors.is_empty() {
    obj(response)["rollback_errors"] = @json.to_json(errors)
  }
}
