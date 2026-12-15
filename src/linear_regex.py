"""Regular expression compilation, validation and execution."""
from __future__ import annotations

import functools
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .labels import ACTPError


_REDOS_REPEATED_GROUP = re.compile(r"\([^)]*\)\s*([+*?]|\{[0-9]+(?:,[0-9]*)?\})")
_UNBOUNDED_QUANT = re.compile(r"(?<!\\)([+*]|\{[0-9]+,\s*\})")
_BOUNDED_QUANT = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")
MAX_REGEX_INPUT_CHARS = 4096

_CONTROL_ESCAPES = {"a": "\a", "n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v"}
# Backslash-b denotes a word boundary outside a character class.
_CLASS_ESCAPES = {**_CONTROL_ESCAPES, "b": "\b"}

try:
    import re2 as _OPTIONAL_RE2  # Optional C++ linear-time RE2 backend
except ImportError:
    _OPTIONAL_RE2 = None


class _NFAState:
    __slots__ = ("id", "eps", "pred", "out", "anchor")

    def __init__(self, sid: int, pred=None, out=None, anchor=None):
        self.id = sid
        self.eps: List[int] = []
        self.pred: Optional[Callable[[str], bool]] = pred
        self.out: Optional[int] = out
        self.anchor: Optional[str] = anchor  # '^', '$', 'b', 'B'


def _is_regex_word_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


class LinearRegexEngine:
    r"""
    Pure-Python non-backtracking Thompson NFA regex engine (O(|P| * |T|) worst-case).
    Eliminates catastrophic exponential and polynomial ReDoS backtracking without external deps.
    Supports: literals, escapes, '.', \d/\D/\w/\W/\s/\S, [...], [^...], (...), (?:...),
    |, *, +, ?, {m}, {m,}, {m,n} (and lazy suffixes), ^, $, \b, \B.
    Enforces strict compile-time state budget (<=512 NFA states, <=1024 epsilon transitions),
    pre-allocation bounded-repeat explosion protection, visited-set epsilon-closure cycle safety,
    and disallows backreferences, lookarounds, and excessive nesting (>16).
    """
    MAX_STATES = 512
    MAX_EPSILON_TRANSITIONS = 1024
    MAX_GROUP_DEPTH = 16
    MAX_BOUNDED_REPEAT = 64

    def __init__(self, pattern: str):
        self.pattern = pattern
        self.states: List[_NFAState] = []
        self._eps_count = 0
        self._pos = 0
        self._len = len(pattern)
        self._depth = 0
        start, end = self._parse_alt()
        if self._pos != self._len:
            raise ValueError(f"Unexpected token at position {self._pos}: {pattern[self._pos:]!r}")
        self.start = start
        self.accept = end

    def _new_state(self, pred=None, out=None, anchor=None) -> int:
        if len(self.states) >= self.MAX_STATES:
            raise ValueError(f"Regex exceeds max NFA state budget ({self.MAX_STATES}).")
        sid = len(self.states)
        self.states.append(_NFAState(sid, pred=pred, out=out, anchor=anchor))
        return sid

    def _add_eps(self, src: int, dst: int) -> None:
        if self._eps_count >= self.MAX_EPSILON_TRANSITIONS:
            raise ValueError(f"Regex exceeds max NFA epsilon-transition budget ({self.MAX_EPSILON_TRANSITIONS}).")
        self.states[src].eps.append(dst)
        self._eps_count += 1

    def _fragment_cost(self, start: int, end: int) -> Tuple[int, int]:
        seen: Set[int] = {start}
        stack = [start]
        eps_total = 0
        while stack:
            u = stack.pop()
            st = self.states[u]
            eps_total += len(st.eps)
            if st.out is not None and st.out not in seen:
                seen.add(st.out)
                stack.append(st.out)
            for v in st.eps:
                if v not in seen:
                    seen.add(v)
                    stack.append(v)
        if end not in seen:
            seen.add(end)
            eps_total += len(self.states[end].eps)
        return len(seen), eps_total

    def _peek(self) -> Optional[str]:
        return self.pattern[self._pos] if self._pos < self._len else None

    def _next(self) -> str:
        ch = self.pattern[self._pos]
        self._pos += 1
        return ch

    def _parse_alt(self) -> Tuple[int, int]:
        branches = [self._parse_concat()]
        while self._peek() == "|":
            self._next()
            branches.append(self._parse_concat())
        if len(branches) == 1:
            return branches[0]
        s = self._new_state()
        e = self._new_state()
        for bs, be in branches:
            self._add_eps(s, bs)
            self._add_eps(be, e)
        return s, e

    def _parse_concat(self) -> Tuple[int, int]:
        parts: List[Tuple[int, int]] = []
        while self._pos < self._len and self._peek() not in (")", "|"):
            parts.append(self._parse_quant())
        if not parts:
            s = self._new_state()
            return s, s
        cur_s, cur_e = parts[0]
        for ps, pe in parts[1:]:
            self._add_eps(cur_e, ps)
            cur_e = pe
        return cur_s, cur_e

    def _clone_fragment(self, start: int, end: int) -> Tuple[int, int]:
        visited: List[int] = []
        seen: Set[int] = {start}
        stack = [start]
        while stack:
            u = stack.pop()
            visited.append(u)
            st = self.states[u]
            if st.out is not None and st.out not in seen:
                seen.add(st.out)
                stack.append(st.out)
            for v in st.eps:
                if v not in seen:
                    seen.add(v)
                    stack.append(v)
        if end not in seen:
            visited.append(end)
        mapping: Dict[int, int] = {}
        for u in visited:
            st = self.states[u]
            mapping[u] = self._new_state(pred=st.pred, anchor=st.anchor)
        for u in visited:
            st = self.states[u]
            nu = mapping[u]
            if st.out is not None:
                self.states[nu].out = mapping[st.out]
            for v in st.eps:
                self._add_eps(nu, mapping[v])
        return mapping[start], mapping[end]

    def _parse_quant(self) -> Tuple[int, int]:
        grouped = self._peek() == "("
        frag_s, frag_e = self._parse_atom()
        if self._pos < self._len and self._peek() in ("*", "+", "?", "{"):
            ch = self._peek()
            if ch == "{" and not re.match(r"\{(?:[0-9]+(?:,[0-9]*)?|,[0-9]*)\}", self.pattern[self._pos:]):
                return frag_s, frag_e
            if (not grouped and self.states[frag_s].anchor) or self.pattern.startswith("{,}", self._pos):
                raise ValueError("Invalid repetition.")
            if ch == "*":
                self._next()
                if self._peek() == "?":
                    self._next()
                s = self._new_state()
                e = self._new_state()
                self._add_eps(s, frag_s)
                self._add_eps(s, e)
                self._add_eps(frag_e, frag_s)
                self._add_eps(frag_e, e)
                frag_s, frag_e = s, e
            elif ch == "+":
                self._next()
                if self._peek() == "?":
                    self._next()
                s = self._new_state()
                e = self._new_state()
                self._add_eps(s, frag_s)
                self._add_eps(frag_e, frag_s)
                self._add_eps(frag_e, e)
                frag_s, frag_e = s, e
            elif ch == "?":
                self._next()
                if self._peek() == "?":
                    self._next()
                s = self._new_state()
                e = self._new_state()
                self._add_eps(s, frag_s)
                self._add_eps(s, e)
                self._add_eps(frag_e, e)
                frag_s, frag_e = s, e
            elif ch == "{":
                m = re.match(r"\{([0-9]*)(?:,([0-9]*))?\}", self.pattern[self._pos:])
                if m and (m.group(1) != "" or (m.group(2) is not None and m.group(2) != "")):
                    self._pos += m.end()
                    if self._peek() == "?":
                        self._next()
                    lo = int(m.group(1)) if m.group(1) != "" else 0
                    hi_str = m.group(2)
                    if hi_str is None:
                        hi = lo
                    elif hi_str == "":
                        hi = None
                    else:
                        hi = int(hi_str)
                        if hi < lo:
                            raise ValueError("Invalid quantifier range {m,n} with n < m.")
                    if lo > self.MAX_BOUNDED_REPEAT or (hi is not None and hi > self.MAX_BOUNDED_REPEAT):
                        raise ValueError(
                            f"Bounded quantifier exceeds safe linear NFA expansion limit ({self.MAX_BOUNDED_REPEAT})."
                        )
                    # Pre-allocation bounded-repeat explosion check (blocks (a{100}){100} before allocating)
                    frag_states, frag_eps = self._fragment_cost(frag_s, frag_e)
                    total_copies = (lo + 1) if hi is None else hi
                    clones_needed = max(0, total_copies - 1)
                    extra_wrapper_states = 2 if hi is None else 2 * (hi - lo)
                    extra_wrapper_eps = (4 if hi is None else 3 * (hi - lo)) + max(0, total_copies - 1)
                    projected_states = len(self.states) + (frag_states * clones_needed) + extra_wrapper_states
                    projected_eps = self._eps_count + (frag_eps * clones_needed) + extra_wrapper_eps
                    if projected_states > self.MAX_STATES:
                        raise ValueError(
                            f"Regex bounded repetition exceeds max NFA state budget ({projected_states} > {self.MAX_STATES})."
                        )
                    if projected_eps > self.MAX_EPSILON_TRANSITIONS:
                        raise ValueError(
                            f"Regex bounded repetition exceeds max NFA epsilon budget ({projected_eps} > {self.MAX_EPSILON_TRANSITIONS})."
                        )
                    pieces: List[Tuple[int, int]] = []
                    for idx in range(lo):
                        pieces.append((frag_s, frag_e) if idx == 0 else self._clone_fragment(frag_s, frag_e))
                    if hi is None:
                        ts, te = self._clone_fragment(frag_s, frag_e) if lo > 0 else (frag_s, frag_e)
                        s = self._new_state()
                        e = self._new_state()
                        self._add_eps(s, ts)
                        self._add_eps(s, e)
                        self._add_eps(te, ts)
                        self._add_eps(te, e)
                        pieces.append((s, e))
                    else:
                        # Clone before adding optional exits to the original fragment.
                        optional = [(frag_s, frag_e) if lo == 0 and j == 0
                                     else self._clone_fragment(frag_s, frag_e)
                                     for j in range(hi - lo)]
                        for os_, oe_ in optional:
                            s = self._new_state()
                            e = self._new_state()
                            self._add_eps(s, os_)
                            self._add_eps(s, e)
                            self._add_eps(oe_, e)
                            pieces.append((s, e))
                    if not pieces:
                        s = self._new_state()
                        frag_s, frag_e = s, s
                    else:
                        cur_s, cur_e = pieces[0]
                        for ps, pe in pieces[1:]:
                            self._add_eps(cur_e, ps)
                            cur_e = pe
                        frag_s, frag_e = cur_s, cur_e
        if self._peek() in ("*", "+", "?") or re.match(r"\{(?:[0-9]+(?:,[0-9]*)?|,[0-9]+)\}", self.pattern[self._pos:]):
            raise ValueError(f"Multiple repeat quantifier '{self._peek()}' is disallowed.")
        return frag_s, frag_e

    def _shorthand_pred(self, code: str) -> Callable[[str], bool]:
        if code == "d":
            return lambda c: c.isdecimal()
        if code == "D":
            return lambda c: not c.isdecimal()
        if code == "w":
            return _is_regex_word_char
        if code == "W":
            return lambda c: not _is_regex_word_char(c)
        if code == "s":
            return lambda c: c.isspace()
        if code == "S":
            return lambda c: not c.isspace()
        raise ValueError(f"Unsupported shorthand \\{code}")

    def _literal_escape(self, ch: str, in_class: bool = False) -> str:
        if ch.isdigit():
            raise ValueError("Numeric escapes disallowed.")
        if ch not in ("x", "u", "U"):
            escapes = _CLASS_ESCAPES if in_class else _CONTROL_ESCAPES
            if ch.isalpha() and ch not in escapes:
                raise ValueError("Unknown alphabetic escape.")
            return escapes.get(ch, ch)
        width = {"x": 2, "u": 4, "U": 8}[ch]
        digits = self.pattern[self._pos:self._pos + width]
        if len(digits) != width or any(c not in "0123456789abcdefABCDEF" for c in digits):
            raise ValueError("Invalid hex escape in regex.")
        self._pos += width
        value = int(digits, 16)
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            raise ValueError("Invalid Unicode scalar in regex.")
        return chr(value)

    def _parse_escape(self) -> Tuple[int, int]:
        if self._pos >= self._len:
            raise ValueError("Trailing backslash in regex.")
        ch = self._next()
        if ch in ("b", "B", "A", "Z"):
            ch = {"A": "^", "Z": "$"}.get(ch, ch)
            e = self._new_state()
            s = self._new_state(out=e, anchor=ch)
            return s, e
        if ch in ("d", "D", "w", "W", "s", "S"):
            e = self._new_state()
            s = self._new_state(pred=self._shorthand_pred(ch), out=e)
            return s, e
        if ch.isdigit():
            raise ValueError("Backreferences are disallowed in linear regex engine.")
        lit = self._literal_escape(ch)
        e = self._new_state()
        s = self._new_state(pred=lambda c, target=lit: c == target, out=e)
        return s, e

    def _parse_class(self) -> Tuple[int, int]:
        neg = False
        if self._peek() == "^":
            neg = True
            self._next()
        preds: List[Callable[[str], bool]] = []
        literals: Set[str] = set()
        ranges: List[Tuple[str, str]] = []
        first = True
        while self._pos < self._len:
            ch = self._peek()
            if ch == "]" and not first:
                self._next()
                break
            first = False
            if ch == "\\":
                self._next()
                if self._pos >= self._len:
                    raise ValueError("Unterminated escape in character class.")
                ec = self._next()
                if ec in ("d", "D", "w", "W", "s", "S"):
                    if self._peek() == "-" and self.pattern[self._pos+1:self._pos+2] != "]":
                        raise ValueError("Shorthand range endpoint disallowed.")
                    preds.append(self._shorthand_pred(ec))
                    continue
                val = self._literal_escape(ec, True)
            else:
                val = self._next()
            if self._pos + 1 < self._len and self.pattern[self._pos] == "-" and self.pattern[self._pos + 1] != "]":
                self._next()
                end_ch = self._next()
                if end_ch == "\\":
                    if self._pos >= self._len:
                        raise ValueError("Unterminated escape in class range.")
                    ec2 = self._next()
                    if ec2 in "dDwWsS":
                        raise ValueError("Shorthand range endpoint disallowed.")
                    end_ch = self._literal_escape(ec2, True)
                if ord(end_ch) < ord(val):
                    raise ValueError(f"Bad character range {val}-{end_ch}")
                ranges.append((val, end_ch))
            else:
                literals.add(val)
        else:
            raise ValueError("Unterminated character class '['.")

        def _match(c: str, lits=frozenset(literals), rngs=tuple(ranges), ps=tuple(preds), invert=neg) -> bool:
            ok = (c in lits) or any(lo <= c <= hi for lo, hi in rngs) or any(p(c) for p in ps)
            return (not ok) if invert else ok

        e = self._new_state()
        s = self._new_state(pred=_match, out=e)
        return s, e

    def _parse_atom(self) -> Tuple[int, int]:
        ch = self._next()
        if ch == "(":
            self._depth += 1
            if self._depth > self.MAX_GROUP_DEPTH:
                raise ValueError("Regex group nesting exceeds safe limit (16).")
            if self._peek() == "?":
                self._next()
                if self._peek() == ":":
                    self._next()
                else:
                    raise ValueError("Unsupported group extension (lookarounds/flags disallowed).")
            s, e = self._parse_alt()
            if self._peek() != ")":
                raise ValueError("Unmatched '(' in regex.")
            self._next()
            self._depth -= 1
            return s, e
        if ch == "[":
            return self._parse_class()
        if ch == "\\":
            return self._parse_escape()
        if ch == ".":
            e = self._new_state()
            s = self._new_state(pred=lambda c: c != "\n", out=e)
            return s, e
        if ch == "^":
            e = self._new_state()
            s = self._new_state(out=e, anchor="^")
            return s, e
        if ch == "$":
            e = self._new_state()
            s = self._new_state(out=e, anchor="$")
            return s, e
        if ch in ("*", "+", "?") or (ch == "{" and re.match(r"(?:[0-9]+(?:,[0-9]*)?|,[0-9]*)\}", self.pattern[self._pos:])):
            raise ValueError(f"Nothing to repeat before '{ch}'.")
        e = self._new_state()
        s = self._new_state(pred=lambda c, target=ch: c == target, out=e)
        return s, e

    def _epsilon_closure(self, seed: Set[int], text: str, idx: int) -> Set[int]:
        n = len(text)
        res = set(seed)
        stack = list(seed)
        while stack:
            u = stack.pop()
            st = self.states[u]
            for v in st.eps:
                if v not in res:
                    res.add(v)
                    stack.append(v)
            if st.anchor is not None and st.out is not None:
                ok = False
                if st.anchor == "^":
                    ok = (idx == 0)
                elif st.anchor == "$":
                    ok = (idx == n)
                elif st.anchor == "b":
                    left_w = (idx > 0 and _is_regex_word_char(text[idx - 1]))
                    right_w = (idx < n and _is_regex_word_char(text[idx]))
                    ok = (left_w != right_w)
                elif st.anchor == "B":
                    left_w = (idx > 0 and _is_regex_word_char(text[idx - 1]))
                    right_w = (idx < n and _is_regex_word_char(text[idx]))
                    ok = (left_w == right_w)
                if ok and st.out not in res:
                    res.add(st.out)
                    stack.append(st.out)
        return res

    def search(self, text: str) -> bool:
        """Unanchored search in guaranteed O(|states| * |text|) time with zero backtracking."""
        states = self.states
        accept = self.accept
        start = self.start
        cur = self._epsilon_closure({start}, text, 0)
        if accept in cur:
            return True
        for i, ch in enumerate(text):
            nxt: Set[int] = set()
            for u in cur:
                st = states[u]
                if st.pred is not None and st.pred(ch):
                    nxt.add(st.out)
            nxt.add(start)
            cur = self._epsilon_closure(nxt, text, i + 1)
            if accept in cur:
                return True
        return False


@functools.lru_cache(maxsize=256)
def compile_linear_regex(pattern: str) -> Any:
    """Compile pattern using optional C++ RE2 or pure-stdlib linear-time Thompson NFA."""
    if _OPTIONAL_RE2 is not None:
        return _OPTIONAL_RE2.compile(pattern)
    return LinearRegexEngine(pattern)


def linear_regex_search(pattern: str, text: str) -> bool:
    """Execute unanchored regex search on a guaranteed linear-time non-backtracking engine."""
    compiled = compile_linear_regex(pattern)
    res = compiled.search(text)
    return bool(res)


def validate_safe_regex(pattern: str) -> None:
    r"""
    State-Budgeted Thompson NFA regex validator (ACTP v1.1.0):
      - Rejects patterns > 128 characters
      - Rejects non-regular constructs (backreferences, lookarounds, unsupported group extensions)
      - Enforces deterministic compile-time NFA budget (<= 512 states, <= 1024 epsilon transitions,
        <= 16 nesting depth, pre-allocation bounded-repeat explosion check)
      - Permits practical regular patterns (e.g. a+b+, \w+@\w+\.com, (foo|bar)+) executed in
        guaranteed O(|P| * |T|) non-backtracking Thompson NFA time.
    """
    if not isinstance(pattern, str) or len(pattern) > 128:
        raise ACTPError("UNSAFE_REGEX", "Regex pattern exceeds 128-character safety limit.")
    try:
        # Always enforce deterministic Thompson NFA state/epsilon budget at compile time
        LinearRegexEngine(pattern)
        compile_linear_regex(pattern)
    except Exception as exc:
        msg = str(exc)
        low = msg.lower()
        if any(k in low for k in ("budget", "limit", "exceeds", "disallowed", "lookaround", "backreference", "nesting")):
            raise ACTPError("UNSAFE_REGEX", f"Unsafe regex rejected by NFA state budget: {msg}") from exc
        raise ACTPError("INVALID_REGEX", f"Invalid or unsupported linear regex: {msg}") from exc
