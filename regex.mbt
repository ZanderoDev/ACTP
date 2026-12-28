///|
fn word(c : Char) -> Bool {
  c.is_ascii_alphabetic() || c.is_ascii_digit() || c == '_'
}

///|
fn escaped(c : Char) -> Char raise {
  match c {
    'a' => '\u0007'
    'b' => '\u0008'
    'f' => '\u000c'
    'v' => '\u000b'
    't' => '\t'
    'r' => '\r'
    'n' => '\n'
    _ if word(c) => fail("UNSAFE_REGEX")
    _ => c
  }
}

///|
fn class_char(p : Array[Char], i : Int32) -> (Char, Int32) raise {
  guard i < p.length() else { fail("UNSAFE_REGEX") }
  if p[i] != '\\' {
    return (p[i], i + 1)
  }
  guard i + 1 < p.length() else { fail("UNSAFE_REGEX") }
  (escaped(p[i + 1]), i + 2)
}

// Each frontier contains matching end positions. Repetition propagates
// forward once, so ambiguous repetitions never trigger backtracking.

///|
fn regex(pattern : String, text : String) -> Bool raise {
  guard pattern.length() <= 256 && text.length() <= 65536 else {
    fail("BUDGET_EXCEEDED")
  }
  let p = pattern.to_array()
  let s = text.to_array()
  let n = s.length()
  let mut front = Array::make(n + 1, true)
  let mut i = 0
  while i < p.length() {
    let c = p[i]
    i += 1
    if c == '^' || c == '$' || (c == '\\' && p.get(i) == Some('b')) {
      if c == '\\' {
        i += 1
      }
      for j in 0..<=n {
        let yes = match c {
          '^' => j == 0
          '$' => j == n
          _ => (j > 0 && word(s[j - 1])) != (j < n && word(s[j]))
        }
        front[j] = front[j] && yes
      }
      continue
    }
    let ranges : Array[(Char, Char)] = []
    let mut neg = false
    let mut kind = ' '
    if c == '[' {
      neg = p.get(i) == Some('^')
      if neg {
        i += 1
      }
      while i < p.length() && p[i] != ']' {
        let (lo, next) = class_char(p, i)
        i = next
        if p.get(i) == Some('-') && p.get(i + 1) != Some(']') {
          let (hi, end) = class_char(p, i + 1)
          guard lo <= hi else { fail("UNSAFE_REGEX") }
          i = end
          ranges.push((lo, hi))
        } else {
          ranges.push((lo, lo))
        }
      }
      guard i < p.length() && !ranges.is_empty() else { fail("UNSAFE_REGEX") }
      i += 1
    } else if c == '.' {
      kind = '.'
    } else if c == '\\' && i < p.length() && "dswDSW".contains_char(p[i]) {
      kind = p[i]
      neg = "DSW".contains_char(kind)
      i += 1
    } else {
      guard !"()*+?|{}".contains_char(c) else { fail("UNSAFE_REGEX") }
      let (v, next) = class_char(p, i - 1)
      i = next
      ranges.push((v, v))
    }
    let q = p.get(i).unwrap_or(' ')
    if "*+?".contains_char(q) {
      i += 1
    }
    let next = if q == '*' || q == '?' {
      front.copy()
    } else {
      Array::make(n + 1, false)
    }
    for j, ch in s {
      let yes = match kind {
        '.' => ch != '\n'
        'd' | 'D' => ch.is_ascii_digit()
        's' | 'S' => ch.is_whitespace()
        'w' | 'W' => word(ch)
        _ => ranges.iter().any(r => r.0 <= ch && ch <= r.1)
      }
      if yes != neg && (front[j] || ((q == '*' || q == '+') && next[j])) {
        next[j + 1] = true
      }
    }
    front = next
  }
  front.contains(true)
}
