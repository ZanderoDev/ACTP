///|
fn word(c : Char) -> Bool {
  c != '-' && qword(c)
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
priv enum Pattern {
  Consume((Char) -> Bool)
  Assert(Char)
  Sequence(Array[Pattern])
  Choice(Array[Pattern])
  Repeat(Pattern, Int32, Int32)
}

///|
priv struct RegexParser {
  chars : Array[Char]
  mut pos : Int32
}

///|
fn RegexParser::peek(p : RegexParser) -> Char? {
  p.chars.get(p.pos)
}

///|
fn RegexParser::take(p : RegexParser) -> Char raise {
  guard p.peek() is Some(c) else { fail("INVALID_REGEX") }
  p.pos += 1
  c
}

///|
fn RegexParser::accept(p : RegexParser, c : Char) -> Bool {
  if p.peek() != Some(c) {
    return false
  }
  p.pos += 1
  true
}

///|
fn RegexParser::scalar(p : RegexParser) -> Char raise {
  if !p.accept('\\') {
    return p.take()
  }
  let code = p.take()
  let width = match code {
    'x' => 2
    'u' => 4
    'U' => 8
    _ => return escaped(code)
  }
  let mut n = 0
  for _ in 0..<width {
    let c = p.take().to_ascii_lowercase()
    guard c.is_ascii_hexdigit() else { fail("INVALID_REGEX") }
    n = n * 16 + c.to_int() - (if c.is_ascii_digit() { 48 } else { 87 })
    guard n <= 0x10ffff else { fail("INVALID_REGEX") }
  }
  guard n.to_char() is Some(ch) else { fail("INVALID_REGEX") }
  ch
}

///|
fn shorthand(kind : Char, c : Char) -> Bool {
  let yes = match kind.to_ascii_lowercase() {
    'd' => category(c) == 9
    'w' => word(c)
    _ => c.is_whitespace()
  }
  yes != kind.is_ascii_uppercase()
}

///|
fn RegexParser::atom(p : RegexParser, depth : Int32) -> Pattern raise {
  let c = p.take()
  match c {
    '(' => {
      guard depth < 16 else { fail("UNSAFE_REGEX") }
      if p.accept('?') {
        guard p.accept(':') else { fail("UNSAFE_REGEX") }
      }
      let group = p.alternatives(depth + 1)
      guard p.accept(')') else { fail("INVALID_REGEX") }
      group
    }
    '[' => {
      let neg = p.accept('^')
      let ranges = []
      let classes = []
      while p.peek() != Some(']') || (ranges.is_empty() && classes.is_empty()) {
        if p.peek() == Some('\\') &&
          p.chars.get(p.pos + 1) is Some(kind) &&
          "dswDSW".contains_char(kind) {
          p.pos += 2
          if p.peek() == Some('-') && p.chars.get(p.pos + 1) != Some(']') {
            fail("INVALID_REGEX")
          }
          classes.push(kind)
          continue
        }
        let lo = p.scalar()
        let hi = if p.chars.get(p.pos + 1) != Some(']') && p.accept('-') {
          p.scalar()
        } else {
          lo
        }
        guard lo <= hi else { fail("INVALID_REGEX") }
        ranges.push((lo, hi))
      }
      p.pos += 1
      Consume(ch => {
        (
          ranges.iter().any(r => ch >= r.0 && ch <= r.1) ||
          classes.iter().any(k => shorthand(k, ch))
        ) !=
        neg
      })
    }
    '^' | '$' => Assert(c)
    '.' => Consume(ch => ch != '\n')
    '\\' if p.peek() is Some(code) && "bBAZ".contains_char(code) =>
      Assert(p.take())
    '\\' if p.peek() is Some(code) && "dswDSW".contains_char(code) => {
      p.pos += 1
      Consume(ch => shorthand(code, ch))
    }
    '*' | '+' | '?' => fail("INVALID_REGEX")
    _ => {
      p.pos -= 1
      let literal = p.scalar()
      Consume(ch => ch == literal)
    }
  }
}

///|
fn RegexParser::count(p : RegexParser) -> Int32 raise {
  let mut n = 0
  while p.peek() is Some(c) && c.is_ascii_digit() {
    p.pos += 1
    n = n * 10 + c.to_int() - 48
    guard n <= 64 else { fail("UNSAFE_REGEX") }
  }
  n
}

///|
fn RegexParser::alternatives(p : RegexParser, depth : Int32) -> Pattern raise {
  let options = []
  while true {
    let seq = []
    while p.peek() is Some(c) && c != ')' && c != '|' {
      guard !p.quantifier() else { fail("INVALID_REGEX") }
      let atom = p.atom(depth)
      let (lo, hi) = if p.accept('*') {
        (0, -1)
      } else if p.accept('+') {
        (1, -1)
      } else if p.accept('?') {
        (0, 1)
      } else if p.quantifier() && p.accept('{') {
        let start = p.pos
        let min = p.count()
        let max = if p.accept(',') {
          if p.peek() == Some('}') && p.pos > start + 1 {
            -1
          } else {
            p.count()
          }
        } else {
          min
        }
        guard p.pos > start &&
          !(p.pos == start + 1 && p.chars[start] == ',') &&
          p.accept('}') &&
          (max < 0 || max >= min) else {
          fail("INVALID_REGEX")
        }
        (min, max)
      } else {
        seq.push(atom)
        continue
      }
      guard !(atom is Assert(_)) else { fail("INVALID_REGEX") }
      ignore(p.accept('?'))
      seq.push(Repeat(atom, lo, hi))
    }
    options.push(Sequence(seq))
    if !p.accept('|') {
      break
    }
  }
  if options.length() == 1 {
    options[0]
  } else {
    Choice(options)
  }
}

///|
priv enum Transition {
  Epsilon
  Anchor(Char)
  Read((Char) -> Bool)
}

///|
priv struct Nfa {
  edges : Array[Array[(Transition, Int32)]]
  mut epsilon : Int32
}

///|
fn Nfa::state(n : Nfa) -> Int32 raise {
  guard n.edges.length() < 512 else { fail("UNSAFE_REGEX") }
  n.edges.push([])
  n.edges.length() - 1
}

///|
fn Nfa::link(n : Nfa, a : Int32, b : Int32) -> Unit raise {
  guard n.epsilon < 1024 else { fail("UNSAFE_REGEX") }
  n.epsilon += 1
  n.edges[a].push((Epsilon, b))
}

///|
fn Nfa::compile(n : Nfa, expr : Pattern) -> (Int32, Int32) raise {
  match expr {
    Sequence(items) if !items.is_empty() => {
      let (start, first) = n.compile(items[0])
      let mut last = first
      for item in items[1:] {
        let (a, b) = n.compile(item)
        n.link(last, a)
        last = b
      }
      return (start, last)
    }
    _ => ()
  }
  let start = n.state()
  let end = n.state()
  match expr {
    Consume(test_char) => n.edges[start].push((Read(test_char), end))
    Assert(c) => n.edges[start].push((Anchor(c), end))
    Sequence(_) => n.link(start, end)
    Choice(items) =>
      for item in items {
        let (a, b) = n.compile(item)
        n.link(start, a)
        n.link(b, end)
      }
    Repeat(item, min, max) => {
      let mut cursor = start
      let count = if max < 0 { min.max(1) } else { max }
      for i in 0..<count {
        let (a, b) = n.compile(item)
        n.link(cursor, a)
        if i >= min {
          n.link(cursor, b)
        }
        if max < 0 && i == count - 1 {
          n.link(b, a)
        }
        cursor = b
      }
      n.link(cursor, end)
    }
  }
  (start, end)
}

// Visit each state at most once per input position, even for nullable loops.

///|
fn compile_regex(pattern : String) -> (Nfa, Int32, Int32) raise {
  guard pattern.char_length() <= 128 else { fail("UNSAFE_REGEX") }
  let parser : RegexParser = { chars: pattern.to_array(), pos: 0, }
  let expr = parser.alternatives(0)
  guard parser.peek() is None else { fail("INVALID_REGEX") }
  let n : Nfa = { edges: [], epsilon: 0, }
  let (start, end) = n.compile(expr)
  (n, start, end)
}

///|
pub fn regex_size(pattern : String) -> (Int32, Int32) raise {
  let (n, _, _) = compile_regex(pattern)
  (n.edges.length(), n.epsilon)
}

///|
fn regex(pattern : String, text : String) -> Bool raise {
  guard text.char_length() <= 65536 else { fail("BUDGET_EXCEEDED") }
  let (n, start, end) = compile_regex(pattern)
  let seen = Array::make(n.edges.length(), -1)
  let input = text.to_array()
  let mut front = []
  for i in 0..<=input.length() {
    front.push(start)
    let next = []
    let boundary = (i > 0 && word(input[i - 1])) !=
      (i < input.length() && word(input[i]))
    while front.pop() is Some(state) {
      if state == end {
        return true
      }
      if seen[state] == i {
        continue
      }
      seen[state] = i
      for edge in n.edges[state] {
        let (kind, to) = edge
        match kind {
          Epsilon => front.push(to)
          Anchor(c) => {
            let ok = match c {
              '^' | 'A' => i == 0
              '$' | 'Z' => i == input.length()
              'b' => boundary
              _ => !boundary
            }
            if ok {
              front.push(to)
            }
          }
          Read(matches) =>
            if i < input.length() && matches(input[i]) {
              next.push(to)
            }
        }
      }
    }
    front = next
  }
  false
}

///|
fn RegexParser::quantifier(p : RegexParser) -> Bool {
  if p.peek() != Some('{') {
    return false
  }
  let mut j = p.pos + 1
  while p.chars.get(j) is Some(c) && c.is_ascii_digit() {
    j += 1
  }
  if p.chars.get(j) == Some(',') {
    j += 1
    while p.chars.get(j) is Some(c) && c.is_ascii_digit() {
      j += 1
    }
  }
  j > p.pos + 1 && p.chars.get(j) == Some('}')
}

///|
pub fn linear_regex_search(pattern : String, input : String) -> Bool raise {
  regex(pattern, input)
}
