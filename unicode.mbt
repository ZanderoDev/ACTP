///|
#borrow(s)
extern "C" fn nfkc(s : String) -> String = "actp_nfkc"

///|
extern "C" fn category(c : Char) -> Int32 = "actp_category"

///|
pub fn canonicalize_text(s : String) -> String {
  let out = StringBuilder()
  for c in nfkc(s) {
    // ICU U_NON_SPACING_MARK, U_CONTROL_CHAR, U_FORMAT_CHAR
    if c != '\n' && c != '\t' && [6, 15, 16].contains(category(c)) {
      continue
    }
    out.write_char(
      match c {
        'ε' | 'е' => 'e'
        'ο' | 'о' => 'o'
        'Ε' | 'Е' => 'E'
        'Ο' | 'О' => 'O'
        'а' => 'a'
        'р' => 'p'
        'с' => 'c'
        'х' => 'x'
        'і' => 'i'
        'А' => 'A'
        'Р' => 'P'
        'С' => 'C'
        'Х' => 'X'
        _ => c
      },
    )
  }
  out.to_string()
}
