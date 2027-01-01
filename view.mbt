///|
struct IndexedView {
  parent : String
  base : Array[Json]
  indices : Array[Int32]
}

///|
pub fn IndexedView::new(parent : String, base : Array[Json]) -> IndexedView {
  { parent, base, indices: Array::makei(base.length(), i => i), }
}

///|
pub fn IndexedView::length(v : IndexedView) -> Int32 {
  v.indices.length()
}

///|
pub fn IndexedView::first(v : IndexedView) -> Json {
  if v.indices.get(0) is Some(i) {
    v.base[i]
  } else {
    @json.null
  }
}

///|
pub fn IndexedView::materialize(v : IndexedView) -> Array[Json] {
  v.indices.map(i => v.base[i])
}

///|
pub fn IndexedView::filter_pred(
  v : IndexedView,
  predicate : (Json) -> Bool,
) -> IndexedView {
  { ..v, indices: v.indices.filter(i => predicate(v.base[i])), }
}

///|
pub fn IndexedView::sort_by(
  v : IndexedView,
  key : String,
  descending~ : Bool = false,
) -> IndexedView {
  let indices = v.indices.copy()
  let sign = if descending { -1 } else { 1 }
  indices
  .mut_view()
  .stable_sort_by((i, j) => {
    sign * cmp(cell(v.base[i], key), cell(v.base[j], key))
  })
  { ..v, indices, }
}

///|
pub fn IndexedView::slice_view(
  v : IndexedView,
  start : Int32,
  end? : Int32,
) -> IndexedView {
  let n = v.length()
  fn clamp(i : Int32) -> Int32 {
    if i < 0 {
      (n + i).max(0)
    } else {
      i.min(n)
    }
  }
  let i = clamp(start)
  let j = clamp(end.unwrap_or(n)).max(i)
  { ..v, indices: v.indices[i:j].to_owned(), }
}

///|
pub fn IndexedView::view_cid(v : IndexedView, op : String) -> String {
  let body = Buffer()
  body.write_bytesview(@utf8.encode(v.parent + "|" + op + "|"))
  for id in v.indices {
    body.write_bytesview(Bytes::makei(4, i => (id >> (i * 8)).to_byte()))
  }
  @hex.encode(@sha256.sum256(body.to_bytes()))[:32].to_owned()
}
