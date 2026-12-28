///|
test "canonical Unicode before tokenization" {
  assert_eq(
    canonicalize_text("Ｄеl\u{200b}еtε\r\n\tﬂow\u{fe0f}"),
    "Delete\n\tflow",
  )
  assert_eq(canonicalize_text("e\u{301}😀\u{0}"), "é😀")
  assert_eq(words("ＧеtHTTPServer"), ["get", "http", "server"])
}
