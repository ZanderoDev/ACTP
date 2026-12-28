function _M0TPC16string10StringView(param0, param1, param2) {
  this.str = param0;
  this.start = param1;
  this.end = param2;
}
function $oob() {
  throw new Error("Index out of bounds");
}
class $PanicError extends Error {}
function $panic(message) {
  throw new $PanicError(message);
}
function _M0TPB13StringBuilder(param0) {
  this.val = param0;
}
var _M0FPB19int__to__string__js = (x, radix) => {
  return x.toString(radix);
};
function $make_array_len_and_init(a, b) {
  const arr = new Array(a);
  arr.fill(b);
  return arr;
}
var _M0FPB13js__index__of = (s, start, end, p) => {
  if (end - start < p.length) return -1;
  if (end === s.length) return s.indexOf(p, start);
  const i = s.substring(start, end).indexOf(p);
  return i < 0 ? i : start + i;
};
var _M0FPB13js__substring = (s, start, end) => start === 0 && end === s.length ? s : s.substring(start, end);
var _M0FPB22js__code__unit__string = (c) => String.fromCharCode(c);
function _M0TPB5ArrayGUdddEE(param0, param1) {
  this.buf = param0;
  this.len = param1;
}
function _M0TPB12MutArrayViewGUiiiiEE(param0, param1, param2) {
  this.buf = param0;
  this.start = param1;
  this.end = param2;
}
function _M0TPB8MutLocalGiE(param0) {
  this.val = param0;
}
var _M0FP210zanderodev10actp__site6action = (n,k)=>n[k]();
var _M0FP210zanderodev10actp__site4attr = (n,k)=>n.getAttribute(k)??"";
var _M0FP210zanderodev10actp__site4copy = (s,f)=>Promise.resolve().then(()=>navigator.clipboard.writeText(s)).then(()=>f(true),()=>f(false));
var _M0FP210zanderodev10actp__site4each = (s,f)=>document.querySelectorAll(s).forEach(n=>f(n));
var _M0FP210zanderodev10actp__site3get = (n,k)=>String(n[k]);
var _M0FP210zanderodev10actp__site4hide = (n,b)=>{n.hidden=b};
var _M0FP210zanderodev10actp__site7capture = (n,e)=>n.setPointerCapture(e.pointerId);
var _M0FP210zanderodev10actp__site8captured = (n,e)=>n.hasPointerCapture(e.pointerId);
var _M0FP210zanderodev10actp__site5clear = (n,w,h)=>n.clearRect(0,0,w,h);
var _M0FP210zanderodev10actp__site3ctx = n=>n.getContext("2d");
var _M0FP210zanderodev10actp__site8draw__to = (n,k,x,y)=>n[k](x,y);
var _M0FP210zanderodev10actp__site5frame = f=>requestAnimationFrame(f);
var _M0FP210zanderodev10actp__site6listen = (n,e,f)=>n.addEventListener(e,f);
var _M0FP210zanderodev10actp__site6number = (n,k)=>Number(n[k]);
var _M0FP210zanderodev10actp__site12pixel__ratio = ()=>devicePixelRatio;
var _M0FP210zanderodev10actp__site7reduced = ()=>matchMedia("(prefers-reduced-motion: reduce)").matches;
var _M0FP210zanderodev10actp__site6resize = (n,f)=>new ResizeObserver(()=>f()).observe(n);
var _M0FP210zanderodev10actp__site3set = (n,k,v)=>{n[k]=v};
var _M0FP210zanderodev10actp__site10visibility = (n,f)=>new IntersectionObserver(([e])=>f(e.isIntersecting)).observe(n);
function $compare_float(a, b) {
  return (a >= b) - (a <= b);
}
function _M0TPB5ArrayGUiiiiEE(param0, param1) {
  this.buf = param0;
  this.len = param1;
}
function _M0TPB8MutLocalGdE(param0) {
  this.val = param0;
}
function _M0TPB8MutLocalGbE(param0) {
  this.val = param0;
}
var _M0FP210zanderodev10actp__site5later = (ms,f)=>setTimeout(f,ms);
var _M0FP210zanderodev10actp__site12select__node = n=>window.getSelection().selectAllChildren(n);
var _M0FP210zanderodev10actp__site9set__attr = (n,k,v)=>n.setAttribute(k,v);
var _M0FP210zanderodev10actp__site6toggle = (n,k,b)=>n.classList.toggle(k,b);
function _M0TPB5ArrayGRP210zanderodev10actp__site4NodeE(param0, param1) {
  this.buf = param0;
  this.len = param1;
}
var _M0FP092moonbitlang_2fcore_2fbuiltin_2fStringBuilder_24as_24_40moonbitlang_2fcore_2fbuiltin_2eLogger = { method_0: _M0IPB13StringBuilderPB6Logger13write__string, method_1: _M0IP016_24default__implPB6Logger16write__substringGRPB13StringBuilderE, method_2: _M0IPB13StringBuilderPB6Logger11write__view, method_3: _M0IPB13StringBuilderPB6Logger11write__char, method_4: _M0IP016_24default__implPB6Logger28write__string__interpolationGRPB13StringBuilderE, method_5: _M0IP016_24default__implPB6Logger5writeGRPB13StringBuilderE };
var _M0MPC16string6String4trimN6recordS466 = new _M0TPC16string10StringView("\t\n\r ", 0, 4);
var _M0FP210zanderodev10actp__site4knotN5tupleS623 = { _0: -0.12, _1: 0 };
var _M0FP210zanderodev10actp__site4knotN5tupleS624 = { _0: 0.12, _1: 0 };
var _M0FP210zanderodev10actp__site4knotN5tupleS625 = { _0: 0, _1: -0.12 };
var _M0FP210zanderodev10actp__site4knotN5tupleS626 = { _0: 0, _1: 0.12 };
var _M0FP210zanderodev10actp__site4knotN5tupleS627 = { _0: 0, _1: 0 };
var _M0FP210zanderodev10actp__site4knotN5tupleS628 = { _0: 0, _1: 0 };
var _M0MPC16string10StringView4findN6constrS282 = 0;
function _M0MPC15array10FixedArray12unsafe__blitGRPB17UnsafeMaybeUninitGUiiiiEEE(dst, dst_offset, src, src_offset, len) {
  if (dst === src && dst_offset < src_offset) {
    let _tmp = 0;
    while (true) {
      const i = _tmp;
      if (i < len) {
        const _tmp$2 = dst_offset + i | 0;
        const _tmp$3 = src_offset + i | 0;
        if (_tmp$2 >>> 0 < dst.length) {
          dst[_tmp$2] = _tmp$3 >>> 0 < src.length ? src[_tmp$3] : $oob();
        } else {
          $oob();
        }
        _tmp = i + 1 | 0;
        continue;
      } else {
        return;
      }
    }
  } else {
    let _tmp = len - 1 | 0;
    let _tmp$2 = len > 0;
    while (true) {
      const i = _tmp;
      const _more = _tmp$2;
      if (_more) {
        const _tmp$3 = dst_offset + i | 0;
        const _tmp$4 = src_offset + i | 0;
        if (_tmp$3 >>> 0 < dst.length) {
          dst[_tmp$3] = _tmp$4 >>> 0 < src.length ? src[_tmp$4] : $oob();
        } else {
          $oob();
        }
        _tmp = i - 1 | 0;
        _tmp$2 = i > 0;
        continue;
      } else {
        return;
      }
    }
  }
}
function _M0MPC15array10FixedArray12unsafe__blitGRPB17UnsafeMaybeUninitGRP210zanderodev10actp__site4NodeEE(dst, dst_offset, src, src_offset, len) {
  if (dst === src && dst_offset < src_offset) {
    let _tmp = 0;
    while (true) {
      const i = _tmp;
      if (i < len) {
        const _tmp$2 = dst_offset + i | 0;
        const _tmp$3 = src_offset + i | 0;
        if (_tmp$2 >>> 0 < dst.length) {
          dst[_tmp$2] = _tmp$3 >>> 0 < src.length ? src[_tmp$3] : $oob();
        } else {
          $oob();
        }
        _tmp = i + 1 | 0;
        continue;
      } else {
        return;
      }
    }
  } else {
    let _tmp = len - 1 | 0;
    let _tmp$2 = len > 0;
    while (true) {
      const i = _tmp;
      const _more = _tmp$2;
      if (_more) {
        const _tmp$3 = dst_offset + i | 0;
        const _tmp$4 = src_offset + i | 0;
        if (_tmp$3 >>> 0 < dst.length) {
          dst[_tmp$3] = _tmp$4 >>> 0 < src.length ? src[_tmp$4] : $oob();
        } else {
          $oob();
        }
        _tmp = i - 1 | 0;
        _tmp$2 = i > 0;
        continue;
      } else {
        return;
      }
    }
  }
}
function _M0MPB18UninitializedArray12unsafe__blitGUiiiiEE(dst, dst_offset, src, src_offset, len) {
  _M0MPC15array10FixedArray12unsafe__blitGRPB17UnsafeMaybeUninitGUiiiiEEE(dst, dst_offset, src, src_offset, len);
}
function _M0MPB18UninitializedArray12unsafe__blitGRP210zanderodev10actp__site4NodeE(dst, dst_offset, src, src_offset, len) {
  _M0MPC15array10FixedArray12unsafe__blitGRPB17UnsafeMaybeUninitGRP210zanderodev10actp__site4NodeEE(dst, dst_offset, src, src_offset, len);
}
function _M0MPB18UninitializedArray23unsafe__make__and__blitGUiiiiEE(src, allocate_len, src_offset, dst_offset, blit_len) {
  const dst = new Array(allocate_len);
  _M0MPB18UninitializedArray12unsafe__blitGUiiiiEE(dst, dst_offset, src, src_offset, blit_len);
  return dst;
}
function _M0MPB18UninitializedArray23unsafe__make__and__blitGRP210zanderodev10actp__site4NodeE(src, allocate_len, src_offset, dst_offset, blit_len) {
  const dst = new Array(allocate_len);
  _M0MPB18UninitializedArray12unsafe__blitGRP210zanderodev10actp__site4NodeE(dst, dst_offset, src, src_offset, blit_len);
  return dst;
}
function _M0MPB13StringBuilder13write__objectGiE(self, obj) {
  _M0IP016_24default__implPB4Show6outputGiE(obj, { self: self, method_table: _M0FP092moonbitlang_2fcore_2fbuiltin_2fStringBuilder_24as_24_40moonbitlang_2fcore_2fbuiltin_2eLogger });
}
function _M0MPB18UninitializedArray23make__and__blit_2einnerGUiiiiEE(src, allocate_len, len, src_offset, dst_offset) {
  let _tmp;
  if (allocate_len >= 0) {
    let _tmp$2;
    if (len >= 0) {
      let _tmp$3;
      const _p = src.length;
      if (src_offset >= 0 && src_offset <= (_p - len | 0)) {
        _tmp$3 = dst_offset >= 0 && dst_offset <= (allocate_len - len | 0);
      } else {
        _tmp$3 = false;
      }
      _tmp$2 = _tmp$3;
    } else {
      _tmp$2 = false;
    }
    _tmp = _tmp$2;
  } else {
    _tmp = false;
  }
  if (_tmp) {
    return _M0MPB18UninitializedArray23unsafe__make__and__blitGUiiiiEE(src, allocate_len, src_offset, dst_offset, len);
  } else {
    const _string_builder = _M0MPB13StringBuilder21StringBuilder_2einner(8);
    const _p = "bounds check failed: allocate_len = ";
    _string_builder.val = `${_string_builder.val}${_p}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, allocate_len);
    const _p$2 = ", src_offset = ";
    _string_builder.val = `${_string_builder.val}${_p$2}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, src_offset);
    const _p$3 = ", dst_offset = ";
    _string_builder.val = `${_string_builder.val}${_p$3}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, dst_offset);
    const _p$4 = ", len = ";
    _string_builder.val = `${_string_builder.val}${_p$4}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, len);
    const _p$5 = ", src.length = ";
    _string_builder.val = `${_string_builder.val}${_p$5}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, src.length);
    return $panic(_string_builder.val);
  }
}
function _M0MPB18UninitializedArray23make__and__blit_2einnerGRP210zanderodev10actp__site4NodeE(src, allocate_len, len, src_offset, dst_offset) {
  let _tmp;
  if (allocate_len >= 0) {
    let _tmp$2;
    if (len >= 0) {
      let _tmp$3;
      const _p = src.length;
      if (src_offset >= 0 && src_offset <= (_p - len | 0)) {
        _tmp$3 = dst_offset >= 0 && dst_offset <= (allocate_len - len | 0);
      } else {
        _tmp$3 = false;
      }
      _tmp$2 = _tmp$3;
    } else {
      _tmp$2 = false;
    }
    _tmp = _tmp$2;
  } else {
    _tmp = false;
  }
  if (_tmp) {
    return _M0MPB18UninitializedArray23unsafe__make__and__blitGRP210zanderodev10actp__site4NodeE(src, allocate_len, src_offset, dst_offset, len);
  } else {
    const _string_builder = _M0MPB13StringBuilder21StringBuilder_2einner(8);
    const _p = "bounds check failed: allocate_len = ";
    _string_builder.val = `${_string_builder.val}${_p}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, allocate_len);
    const _p$2 = ", src_offset = ";
    _string_builder.val = `${_string_builder.val}${_p$2}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, src_offset);
    const _p$3 = ", dst_offset = ";
    _string_builder.val = `${_string_builder.val}${_p$3}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, dst_offset);
    const _p$4 = ", len = ";
    _string_builder.val = `${_string_builder.val}${_p$4}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, len);
    const _p$5 = ", src.length = ";
    _string_builder.val = `${_string_builder.val}${_p$5}`;
    _M0MPB13StringBuilder13write__objectGiE(_string_builder, src.length);
    return $panic(_string_builder.val);
  }
}
function _M0MPB13StringBuilder21StringBuilder_2einner(capacity) {
  return capacity >= 0 ? new _M0TPB13StringBuilder("") : $panic("capacity must be non-negative");
}
function _M0IPB13StringBuilderPB6Logger11write__char(self, ch) {
  self.val = `${self.val}${String.fromCodePoint(ch)}`;
}
function _M0IPB13StringBuilderPB6Logger13write__string(self, str) {
  self.val = `${self.val}${str}`;
}
function _M0FPB32code__point__of__surrogate__pair(leading, trailing) {
  return (((Math.imul(leading - 55296 | 0, 1024) | 0) + trailing | 0) - 56320 | 0) + 65536 | 0;
}
function _M0MPC16string6String16unsafe__char__at(self, index) {
  const c1 = self.charCodeAt(index);
  if (c1 >= 55296 && c1 <= 56319) {
    const c2 = self.charCodeAt(index + 1 | 0);
    return _M0FPB32code__point__of__surrogate__pair(c1, c2);
  } else {
    return c1;
  }
}
function _M0MPC16string6String26unsafe__clamp__end__offset(self, base, lo, end_bound, end) {
  const rel_lo = lo - base | 0;
  const len = end_bound - base | 0;
  if (end <= rel_lo) {
    return lo;
  } else {
    if (end >= len) {
      return end_bound;
    } else {
      const pos = base + end | 0;
      let _tmp;
      const _p = self.charCodeAt(pos);
      if (_p >= 56320 && _p <= 57343) {
        const _p$2 = self.charCodeAt(pos - 1 | 0);
        _tmp = _p$2 >= 55296 && _p$2 <= 56319;
      } else {
        _tmp = false;
      }
      if (_tmp) {
        return pos - 1 | 0;
      } else {
        return pos;
      }
    }
  }
}
function _M0MPC16string6String28unsafe__clamp__start__offset(self, base, end_bound, start) {
  const len = end_bound - base | 0;
  if (start <= 0) {
    return base;
  } else {
    if (start >= len) {
      return end_bound;
    } else {
      const pos = base + start | 0;
      let _tmp;
      const _p = self.charCodeAt(pos);
      if (_p >= 56320 && _p <= 57343) {
        const _p$2 = self.charCodeAt(pos - 1 | 0);
        _tmp = _p$2 >= 55296 && _p$2 <= 56319;
      } else {
        _tmp = false;
      }
      if (_tmp) {
        return pos + 1 | 0;
      } else {
        return pos;
      }
    }
  }
}
function _M0IP016_24default__implPB2Eq10not__equalGUddEE(x, y) {
  return !(x._0 === y._0 && x._1 === y._1);
}
function _M0IP016_24default__implPB6Logger28write__string__interpolationGRPB13StringBuilderE(self, show) {
  show.method_table.method_0(show.self, { self: self, method_table: _M0FP092moonbitlang_2fcore_2fbuiltin_2fStringBuilder_24as_24_40moonbitlang_2fcore_2fbuiltin_2eLogger });
}
function _M0IP016_24default__implPB6Logger5writeGRPB13StringBuilderE(self, show) {
  show.method_table.method_0(show.self, { self: self, method_table: _M0FP092moonbitlang_2fcore_2fbuiltin_2fStringBuilder_24as_24_40moonbitlang_2fcore_2fbuiltin_2eLogger });
}
function _M0IP016_24default__implPB6Logger16write__substringGRPB13StringBuilderE(self, value, start, len) {
  const _bind = start + len | 0;
  const _bind$2 = value.length;
  const _bind$3 = _M0MPC16string6String28unsafe__clamp__start__offset(value, 0, _bind$2, start);
  const _bind$4 = _M0MPC16string6String26unsafe__clamp__end__offset(value, 0, _bind$3, _bind$2, _bind);
  _M0IPB13StringBuilderPB6Logger11write__view(self, new _M0TPC16string10StringView(value, _bind$3, _bind$4));
}
function _M0IP016_24default__implPB4Show6outputGiE(self, logger) {
  logger.method_table.method_0(logger.self, _M0IPC13int3IntPB4Show10to__string(self));
}
function _M0MPC13int3Int18to__string_2einner(self, radix) {
  return _M0FPB19int__to__string__js(self, radix);
}
function _M0MPC16string10StringView9to__owned(self) {
  return self.str.substring(self.start, self.end);
}
function _M0MPC16string6String31offset__of__nth__char__backward(self, n, start_offset, end_offset) {
  let _tmp = end_offset;
  let _tmp$2 = 0;
  while (true) {
    const utf16_offset = _tmp;
    const char_count = _tmp$2;
    if ((utf16_offset - 1 | 0) >= start_offset && char_count < n) {
      const c = self.charCodeAt(utf16_offset - 1 | 0);
      if (c >= 56320 && c <= 57343) {
        _tmp = utf16_offset - 2 | 0;
        _tmp$2 = char_count + 1 | 0;
        continue;
      } else {
        _tmp = utf16_offset - 1 | 0;
        _tmp$2 = char_count + 1 | 0;
        continue;
      }
    } else {
      return char_count < n || utf16_offset < start_offset ? undefined : utf16_offset;
    }
  }
}
function _M0MPC16string6String30offset__of__nth__char__forward(self, n, start_offset, end_offset) {
  if (start_offset >= 0 && start_offset <= end_offset) {
    let _tmp = start_offset;
    let _tmp$2 = 0;
    while (true) {
      const utf16_offset = _tmp;
      const char_count = _tmp$2;
      if (utf16_offset < end_offset && char_count < n) {
        const c = self.charCodeAt(utf16_offset);
        if (c >= 55296 && c <= 56319) {
          _tmp = utf16_offset + 2 | 0;
          _tmp$2 = char_count + 1 | 0;
          continue;
        } else {
          _tmp = utf16_offset + 1 | 0;
          _tmp$2 = char_count + 1 | 0;
          continue;
        }
      } else {
        return char_count < n || utf16_offset >= end_offset ? undefined : utf16_offset;
      }
    }
  } else {
    return $panic("Invalid start index");
  }
}
function _M0MPC16string6String29offset__of__nth__char_2einner(self, i, start, end) {
  let end$2;
  if (end === undefined) {
    end$2 = self.length;
  } else {
    const _Some = end;
    end$2 = _Some;
  }
  return i >= 0 ? _M0MPC16string6String30offset__of__nth__char__forward(self, i, start, end$2) : i < (start - end$2 | 0) ? undefined : _M0MPC16string6String31offset__of__nth__char__backward(self, -i | 0, start, end$2);
}
function _M0IPB13StringBuilderPB6Logger11write__view(self, str) {
  self.val = `${self.val}${_M0MPC16string10StringView9to__owned(str)}`;
}
function _M0FPB19kmp__failure__table(pattern) {
  const m = pattern.end - pattern.start | 0;
  const table = $make_array_len_and_init(m, 0);
  let k = 0;
  let _tmp = 1;
  while (true) {
    const i = _tmp;
    if (i < m) {
      const c = pattern.str.charCodeAt(pattern.start + i | 0);
      while (true) {
        if (k > 0 && c !== pattern.str.charCodeAt(pattern.start + k | 0)) {
          const _tmp$2 = k - 1 | 0;
          k = _tmp$2 >>> 0 < table.length ? table[_tmp$2] : $oob();
          continue;
        } else {
          break;
        }
      }
      if (c === pattern.str.charCodeAt(pattern.start + k | 0)) {
        k = k + 1 | 0;
      }
      if (i >>> 0 < table.length) {
        table[i] = k;
      } else {
        $oob();
      }
      _tmp = i + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  return table;
}
function _M0FPB24find__pattern__kmp__from(target, pattern, start) {
  const n = target.end - target.start | 0;
  const m = pattern.end - pattern.start | 0;
  const table = _M0FPB19kmp__failure__table(pattern);
  let k = 0;
  let _tmp = start;
  while (true) {
    const i = _tmp;
    if (i < n) {
      const c = target.str.charCodeAt(target.start + i | 0);
      while (true) {
        if (k > 0 && c !== pattern.str.charCodeAt(pattern.start + k | 0)) {
          const _tmp$2 = k - 1 | 0;
          k = _tmp$2 >>> 0 < table.length ? table[_tmp$2] : $oob();
          continue;
        } else {
          break;
        }
      }
      if (c === pattern.str.charCodeAt(pattern.start + k | 0)) {
        k = k + 1 | 0;
      }
      if (k === m) {
        return (i - m | 0) + 1 | 0;
      }
      _tmp = i + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  return undefined;
}
function _M0FPB36find__two__anchor__candidate__scalar(data, start, candidate_end, first, last_offset, last) {
  let _tmp = start;
  while (true) {
    const pos = _tmp;
    if (pos < candidate_end) {
      if (data.charCodeAt(pos) === first && data.charCodeAt(pos + last_offset | 0) === last) {
        return pos;
      }
      _tmp = pos + 1 | 0;
      continue;
    } else {
      return -1;
    }
  }
}
function _M0FPB42find__two__anchor__candidate__from__string(data, start, candidate_end, first, last_offset, last) {
  return _M0FPB36find__two__anchor__candidate__scalar(data, start, candidate_end, first, last_offset, last);
}
function _M0FPB21string__ranges__equal(left, left_start, right, right_start, length) {
  let _tmp = 0;
  while (true) {
    const i = _tmp;
    if (i < length) {
      if (left.charCodeAt(left_start + i | 0) !== right.charCodeAt(right_start + i | 0)) {
        return false;
      }
      _tmp = i + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  return true;
}
function _M0FPB22find__by__two__anchors(target, pattern) {
  const target_len = target.end - target.start | 0;
  const pattern_len = pattern.end - pattern.start | 0;
  const target_start = target.start;
  const pattern_start = pattern.start;
  const last_offset = pattern_len - 1 | 0;
  const candidate_end = ((target_start + target_len | 0) - pattern_len | 0) + 1 | 0;
  const first = pattern.str.charCodeAt(pattern.start);
  const last = pattern.str.charCodeAt(pattern.start + last_offset | 0);
  const middle_len = last_offset - 1 | 0;
  let _tmp = target_start;
  let _tmp$2 = 0;
  while (true) {
    const pos = _tmp;
    const failures = _tmp$2;
    if (pos < candidate_end) {
      const found = _M0FPB42find__two__anchor__candidate__from__string(target.str, pos, candidate_end, first, last_offset, last);
      if (found < 0) {
        return undefined;
      }
      if (_M0FPB21string__ranges__equal(target.str, found + 1 | 0, pattern.str, pattern_start + 1 | 0, middle_len)) {
        return found - target_start | 0;
      }
      const failures$2 = failures + 1 | 0;
      const scanned = found - target_start | 0;
      if (failures$2 > 64 || failures$2 > (4 + (scanned / 8 | 0) | 0)) {
        return _M0FPB24find__pattern__kmp__from(target, pattern, scanned + 1 | 0);
      }
      _tmp = found + 1 | 0;
      _tmp$2 = failures$2;
      continue;
    } else {
      return undefined;
    }
  }
}
function _M0FPB13find__pattern(target, pattern) {
  if ((pattern.end - pattern.start | 0) <= 250) {
    const target_start = target.start;
    const pattern_start = pattern.start;
    const found = _M0FPB13js__index__of(target.str, target_start, target_start + (target.end - target.start | 0) | 0, _M0FPB13js__substring(pattern.str, pattern_start, pattern_start + (pattern.end - pattern.start | 0) | 0));
    return found < 0 ? undefined : found - target_start | 0;
  } else {
    return _M0FPB22find__by__two__anchors(target, pattern);
  }
}
function _M0FPB24find__code__unit__scalar(data, start, end, code) {
  let _tmp = start;
  while (true) {
    const pos = _tmp;
    if (pos < end) {
      if (data.charCodeAt(pos) === code) {
        return pos;
      }
      _tmp = pos + 1 | 0;
      continue;
    } else {
      return -1;
    }
  }
}
function _M0FPB30find__code__unit__from__string(data, start, end, code) {
  return (end - start | 0) <= 8 ? _M0FPB24find__code__unit__scalar(data, start, end, code) : _M0FPB13js__index__of(data, start, end, _M0FPB22js__code__unit__string(code));
}
function _M0FPB28find__code__unit__from__view(target, start, end, code) {
  const target_start = target.start;
  const found = _M0FPB30find__code__unit__from__string(target.str, target_start + start | 0, target_start + end | 0, code);
  return found < 0 ? -1 : found - target_start | 0;
}
function _M0MPC16string10StringView16find__code__unit(self, code) {
  const found = _M0FPB28find__code__unit__from__view(self, 0, self.end - self.start | 0, code);
  return found < 0 ? undefined : found;
}
function _M0MPC16string10StringView4find(self, str) {
  const pattern_len = str.end - str.start | 0;
  switch (pattern_len) {
    case 0: {
      return _M0MPC16string10StringView4findN6constrS282;
    }
    case 1: {
      return _M0MPC16string10StringView16find__code__unit(self, str.str.charCodeAt(str.start));
    }
    default: {
      return pattern_len > (self.end - self.start | 0) ? undefined : _M0FPB13find__pattern(self, str);
    }
  }
}
function _M0MPC16string6String8find__by(self, pred) {
  const _p = new _M0TPC16string10StringView(self, 0, self.length);
  const _p$2 = _p.str;
  const _p$3 = _p.start;
  const _p$4 = _p.end;
  let _tmp = _p$3;
  let _tmp$2 = 0;
  while (true) {
    const _p$5 = _tmp;
    const _p$6 = _tmp$2;
    if (_p$5 < _p$4) {
      let _p$7;
      let _p$8;
      _L: {
        const _p$9 = _p$2.charCodeAt(_p$5);
        if (_p$9 >= 55296 && _p$9 <= 56319 && (_p$5 + 1 | 0) < _p$4) {
          const _p$10 = _p$2.charCodeAt(_p$5 + 1 | 0);
          if (_p$10 >= 56320 && _p$10 <= 57343) {
            const _tmp$3 = _p$5 + 2 | 0;
            const _p$11 = (((Math.imul(_p$9 - 55296 | 0, 1024) | 0) + _p$10 | 0) - 56320 | 0) + 65536 | 0;
            _p$7 = _tmp$3;
            _p$8 = _p$11;
            break _L;
          } else {
            const _tmp$3 = _p$5 + 1 | 0;
            const _p$11 = _p$9;
            _p$7 = _tmp$3;
            _p$8 = _p$11;
            break _L;
          }
        } else {
          const _tmp$3 = _p$5 + 1 | 0;
          const _p$10 = _p$9;
          _p$7 = _tmp$3;
          _p$8 = _p$10;
          break _L;
        }
      }
      if (pred(_p$8)) {
        return _p$6;
      }
      _tmp = _p$7;
      const _p$9 = _p$8;
      _tmp$2 = _p$6 + (_p$9 <= 65535 ? 1 : 2) | 0;
      continue;
    } else {
      return undefined;
    }
  }
}
function _M0FPB23array__growth__capacity(current, len, required) {
  if (required < len) {
    $panic("Array capacity overflow");
  }
  const start = current === 0 ? 8 : current;
  let _tmp = start;
  while (true) {
    const space = _tmp;
    if (space < required) {
      const next = Math.imul(space, 2) | 0;
      if (next <= space) {
        return required;
      }
      _tmp = next;
      continue;
    } else {
      return space;
    }
  }
}
function _M0MPC15array5Array8capacityGUiiiiEE(self) {
  return self.buf.length;
}
function _M0MPC15array5Array8capacityGRP210zanderodev10actp__site4NodeE(self) {
  return self.buf.length;
}
function _M0MPC15array5Array14resize__bufferGUiiiiEE(self, new_capacity) {
  const old_buf = self.buf;
  self.buf = [];
  const len = self.len;
  const copy_len = len < new_capacity ? len : new_capacity;
  const new_buf = _M0MPB18UninitializedArray23make__and__blit_2einnerGUiiiiEE(old_buf, new_capacity, copy_len, 0, 0);
  self.buf = new_buf;
}
function _M0MPC15array5Array14resize__bufferGRP210zanderodev10actp__site4NodeE(self, new_capacity) {
  const old_buf = self.buf;
  self.buf = [];
  const len = self.len;
  const copy_len = len < new_capacity ? len : new_capacity;
  const new_buf = _M0MPB18UninitializedArray23make__and__blit_2einnerGRP210zanderodev10actp__site4NodeE(old_buf, new_capacity, copy_len, 0, 0);
  self.buf = new_buf;
}
function _M0MPC15array5Array7reallocGUiiiiEE(self, required) {
  const old_cap = _M0MPC15array5Array8capacityGUiiiiEE(self);
  const new_cap = _M0FPB23array__growth__capacity(old_cap, self.len, required);
  _M0MPC15array5Array14resize__bufferGUiiiiEE(self, new_cap);
}
function _M0MPC15array5Array7reallocGRP210zanderodev10actp__site4NodeE(self, required) {
  const old_cap = _M0MPC15array5Array8capacityGRP210zanderodev10actp__site4NodeE(self);
  const new_cap = _M0FPB23array__growth__capacity(old_cap, self.len, required);
  _M0MPC15array5Array14resize__bufferGRP210zanderodev10actp__site4NodeE(self, new_cap);
}
function _M0MPC15array5Array4pushGUiiiiEE(self, value) {
  if (self.len === self.buf.length) {
    _M0MPC15array5Array7reallocGUiiiiEE(self, self.len + 1 | 0);
  }
  const length = self.len;
  self.buf[length] = value;
  self.len = length + 1 | 0;
}
function _M0MPC15array5Array4pushGRP210zanderodev10actp__site4NodeE(self, value) {
  if (self.len === self.buf.length) {
    _M0MPC15array5Array7reallocGRP210zanderodev10actp__site4NodeE(self, self.len + 1 | 0);
  }
  const length = self.len;
  self.buf[length] = value;
  self.len = length + 1 | 0;
}
function _M0FPB36string__contains__code__unit__scalar(str, start, end, code) {
  let _tmp = start;
  while (true) {
    const i = _tmp;
    if (i < end) {
      if (str.charCodeAt(i) === code) {
        return true;
      }
      _tmp = i + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  return false;
}
function _M0FPB28string__contains__code__unit(str, start, end, code) {
  return _M0FPB36string__contains__code__unit__scalar(str, start, end, code);
}
function _M0MPC16string10StringView20contains__code__unit(self, code) {
  return _M0FPB28string__contains__code__unit(self.str, self.start, self.end, code);
}
function _M0MPC16string10StringView8contains(self, str) {
  const _bind = str.end - str.start | 0;
  switch (_bind) {
    case 0: {
      return true;
    }
    case 1: {
      return _M0MPC16string10StringView20contains__code__unit(self, str.str.charCodeAt(str.start));
    }
    default: {
      const _bind$2 = _M0MPC16string10StringView4find(self, str);
      return !(_bind$2 === undefined);
    }
  }
}
function _M0MPC16string6String8contains(self, str) {
  return _M0MPC16string10StringView8contains(new _M0TPC16string10StringView(self, 0, self.length), str);
}
function _M0FPB23build__ascii__char__set(chars) {
  let bits0 = 0;
  let bits1 = 0;
  let bits2 = 0;
  let bits3 = 0;
  const _bind = chars.str;
  const _bind$2 = chars.start;
  const _bind$3 = chars.end;
  let _tmp = _bind$2;
  while (true) {
    const _string_index = _tmp;
    if (_string_index < _bind$3) {
      let _decoded_next_string_index;
      let _decoded_char;
      _L: {
        const _bind$4 = _bind.charCodeAt(_string_index);
        if (_bind$4 >= 55296 && _bind$4 <= 56319 && (_string_index + 1 | 0) < _bind$3) {
          const _bind$5 = _bind.charCodeAt(_string_index + 1 | 0);
          if (_bind$5 >= 56320 && _bind$5 <= 57343) {
            const _tmp$2 = _string_index + 2 | 0;
            const _p = (((Math.imul(_bind$4 - 55296 | 0, 1024) | 0) + _bind$5 | 0) - 56320 | 0) + 65536 | 0;
            _decoded_next_string_index = _tmp$2;
            _decoded_char = _p;
            break _L;
          } else {
            const _tmp$2 = _string_index + 1 | 0;
            const _p = _bind$4;
            _decoded_next_string_index = _tmp$2;
            _decoded_char = _p;
            break _L;
          }
        } else {
          const _tmp$2 = _string_index + 1 | 0;
          const _p = _bind$4;
          _decoded_next_string_index = _tmp$2;
          _decoded_char = _p;
          break _L;
        }
      }
      const code = _decoded_char;
      if (code >>> 0 < 128 >>> 0) {
        const bit = 1 << (code & 31);
        const _bind$4 = code >>> 5 | 0;
        switch (_bind$4) {
          case 0: {
            bits0 = bits0 | bit;
            break;
          }
          case 1: {
            bits1 = bits1 | bit;
            break;
          }
          case 2: {
            bits2 = bits2 | bit;
            break;
          }
          default: {
            bits3 = bits3 | bit;
          }
        }
      } else {
        return undefined;
      }
      _tmp = _decoded_next_string_index;
      continue;
    } else {
      break;
    }
  }
  return { _0: bits0, _1: bits1, _2: bits2, _3: bits3 };
}
function _M0FPB26ascii__char__set__contains(bits0, bits1, bits2, bits3, code) {
  if (code >>> 0 < 128 >>> 0) {
    const bit = 1 << (code & 31);
    const _bind = code >>> 5 | 0;
    switch (_bind) {
      case 0: {
        return (bits0 & bit) !== 0;
      }
      case 1: {
        return (bits1 & bit) !== 0;
      }
      case 2: {
        return (bits2 & bit) !== 0;
      }
      default: {
        return (bits3 & bit) !== 0;
      }
    }
  } else {
    return false;
  }
}
function _M0FPB34string__trim__start__ascii__scalar(str, start, end, bits0, bits1, bits2, bits3) {
  let _tmp = start;
  while (true) {
    const pos = _tmp;
    let _tmp$2;
    if (pos < end) {
      const _p = str.charCodeAt(pos);
      _tmp$2 = _M0FPB26ascii__char__set__contains(bits0, bits1, bits2, bits3, _p);
    } else {
      _tmp$2 = false;
    }
    if (_tmp$2) {
      _tmp = pos + 1 | 0;
      continue;
    } else {
      return pos;
    }
  }
}
function _M0FPB32string__trim__end__ascii__scalar(str, start, end, bits0, bits1, bits2, bits3) {
  let _tmp = end;
  while (true) {
    const pos = _tmp;
    let _tmp$2;
    if (pos > start) {
      const _p = str.charCodeAt(pos - 1 | 0);
      _tmp$2 = _M0FPB26ascii__char__set__contains(bits0, bits1, bits2, bits3, _p);
    } else {
      _tmp$2 = false;
    }
    if (_tmp$2) {
      _tmp = pos - 1 | 0;
      continue;
    } else {
      return pos;
    }
  }
}
function _M0FPB26string__trim__start__ascii(str, start, end, _chars, bits0, bits1, bits2, bits3) {
  return _M0FPB34string__trim__start__ascii__scalar(str, start, end, bits0, bits1, bits2, bits3);
}
function _M0FPB24string__trim__end__ascii(str, start, end, _chars, bits0, bits1, bits2, bits3) {
  return _M0FPB32string__trim__end__ascii__scalar(str, start, end, bits0, bits1, bits2, bits3);
}
function _M0MPC16string10StringView14contains__char(self, c) {
  const len = self.end - self.start | 0;
  if (len > 0) {
    const c$2 = c;
    if (c$2 >= 0 && c$2 <= 65535) {
      return _M0MPC16string10StringView20contains__code__unit(self, c$2 & 65535);
    } else {
      if (c$2 < 0) {
        return false;
      } else {
        if (len >= 2) {
          const adj = c$2 - 65536 | 0;
          const high = 55296 + (adj >> 10) | 0;
          if (high <= 65535) {
            const high$2 = high & 65535;
            const low = (56320 + (adj & 1023) | 0) & 65535;
            let _tmp = 0;
            while (true) {
              const i = _tmp;
              if (i < (len - 1 | 0)) {
                if (self.str.charCodeAt(self.start + i | 0) === high$2) {
                  if (self.str.charCodeAt(self.start + (i + 1 | 0) | 0) === low) {
                    return true;
                  }
                  _tmp = i + 2 | 0;
                  continue;
                }
                _tmp = i + 1 | 0;
                continue;
              } else {
                break;
              }
            }
          } else {
            return false;
          }
        } else {
          return false;
        }
      }
    }
    return false;
  } else {
    return false;
  }
}
function _M0MPC16string10StringView24trim__start__with__chars(self, chars) {
  let _tmp = self;
  while (true) {
    const x = _tmp;
    if ((x.end - x.start | 0) === 0) {
      return x;
    } else {
      const _c = _M0MPC16string6String16unsafe__char__at(x.str, _M0MPC16string6String29offset__of__nth__char_2einner(x.str, 0, x.start, x.end));
      const _tmp$2 = x.str;
      const _bind = _M0MPC16string6String29offset__of__nth__char_2einner(x.str, 1, x.start, x.end);
      let _tmp$3;
      if (_bind === undefined) {
        _tmp$3 = x.end;
      } else {
        const _Some = _bind;
        _tmp$3 = _Some;
      }
      const _x = new _M0TPC16string10StringView(_tmp$2, _tmp$3, x.end);
      if (_M0MPC16string10StringView14contains__char(chars, _c)) {
        _tmp = _x;
        continue;
      } else {
        return x;
      }
    }
  }
}
function _M0MPC16string10StringView22trim__end__with__chars(self, chars) {
  let _tmp = self;
  while (true) {
    const x = _tmp;
    if ((x.end - x.start | 0) === 0) {
      return x;
    } else {
      const _c = _M0MPC16string6String16unsafe__char__at(x.str, _M0MPC16string6String29offset__of__nth__char_2einner(x.str, -1, x.start, x.end));
      const _x = new _M0TPC16string10StringView(x.str, x.start, _M0MPC16string6String29offset__of__nth__char_2einner(x.str, -1, x.start, x.end));
      if (_M0MPC16string10StringView14contains__char(chars, _c)) {
        _tmp = _x;
        continue;
      } else {
        return x;
      }
    }
  }
}
function _M0MPC16string10StringView12trim_2einner(self, chars) {
  const _bind = _M0FPB23build__ascii__char__set(chars);
  if (_bind === undefined) {
    return _M0MPC16string10StringView22trim__end__with__chars(_M0MPC16string10StringView24trim__start__with__chars(self, chars), chars);
  } else {
    const _Some = _bind;
    const _x = _Some;
    const _bits0 = _x._0;
    const _bits1 = _x._1;
    const _bits2 = _x._2;
    const _bits3 = _x._3;
    const start = _M0FPB26string__trim__start__ascii(self.str, self.start, self.end, chars, _bits0, _bits1, _bits2, _bits3);
    const end = _M0FPB24string__trim__end__ascii(self.str, start, self.end, chars, _bits0, _bits1, _bits2, _bits3);
    return new _M0TPC16string10StringView(self.str, start, end);
  }
}
function _M0MPC16string6String12trim_2einner(self, chars) {
  return _M0MPC16string10StringView12trim_2einner(new _M0TPC16string10StringView(self, 0, self.length), chars);
}
function _M0MPC16string6String4trim(self, chars$46$opt) {
  let chars;
  if (chars$46$opt === undefined) {
    chars = _M0MPC16string6String4trimN6recordS466;
  } else {
    const _Some = chars$46$opt;
    chars = _Some;
  }
  return _M0MPC16string6String12trim_2einner(self, chars);
}
function _M0MPC14char4Char20is__ascii__uppercase(self) {
  return self >= 65 && self <= 90;
}
function _M0MPC16string6String9to__lower(self) {
  const _bind = _M0MPC16string6String8find__by(self, (c) => _M0MPC14char4Char20is__ascii__uppercase(c));
  if (_bind === undefined) {
    return self;
  } else {
    const _Some = _bind;
    const _idx = _Some;
    const buf = _M0MPB13StringBuilder21StringBuilder_2einner(self.length);
    const head = new _M0TPC16string10StringView(self, 0, _idx);
    _M0IP016_24default__implPB6Logger16write__substringGRPB13StringBuilderE(buf, head.str, head.start, _idx);
    const _bind_end = self.length;
    let _tmp = _idx;
    while (true) {
      const _string_index = _tmp;
      if (_string_index < _bind_end) {
        let _decoded_next_string_index;
        let _decoded_char;
        _L: {
          const _bind$2 = self.charCodeAt(_string_index);
          if (_bind$2 >= 55296 && _bind$2 <= 56319 && (_string_index + 1 | 0) < _bind_end) {
            const _bind$3 = self.charCodeAt(_string_index + 1 | 0);
            if (_bind$3 >= 56320 && _bind$3 <= 57343) {
              const _tmp$2 = _string_index + 2 | 0;
              const _p = (((Math.imul(_bind$2 - 55296 | 0, 1024) | 0) + _bind$3 | 0) - 56320 | 0) + 65536 | 0;
              _decoded_next_string_index = _tmp$2;
              _decoded_char = _p;
              break _L;
            } else {
              const _tmp$2 = _string_index + 1 | 0;
              const _p = _bind$2;
              _decoded_next_string_index = _tmp$2;
              _decoded_char = _p;
              break _L;
            }
          } else {
            const _tmp$2 = _string_index + 1 | 0;
            const _p = _bind$2;
            _decoded_next_string_index = _tmp$2;
            _decoded_char = _p;
            break _L;
          }
        }
        if (_M0MPC14char4Char20is__ascii__uppercase(_decoded_char)) {
          _M0IPB13StringBuilderPB6Logger11write__char(buf, _decoded_char + 32 | 0);
        } else {
          _M0IPB13StringBuilderPB6Logger11write__char(buf, _decoded_char);
        }
        _tmp = _decoded_next_string_index;
        continue;
      } else {
        break;
      }
    }
    return buf.val;
  }
}
function _M0IPC13int3IntPB4Show10to__string(self) {
  return _M0MPC13int3Int18to__string_2einner(self, 10);
}
function _M0MPC15array5Array20unsafe__make__uninitGUdddEE(len) {
  return new _M0TPB5ArrayGUdddEE(new Array(len), len);
}
function _M0MPC16double6Double7to__int(self) {
  return self !== self ? 0 : self >= 2147483647 ? 2147483647 : self <= -2147483648 ? -2147483648 : self | 0;
}
function _M0MPC16double6Double3min(_tmp, _tmp$2) {
  return Math.min(_tmp, _tmp$2);
}
function _M0MPC16double6Double3max(_tmp, _tmp$2) {
  return Math.max(_tmp, _tmp$2);
}
function _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, i, j) {
  const temp = arr.buf[arr.start + i | 0];
  arr.buf[arr.start + i | 0] = arr.buf[arr.start + j | 0];
  arr.buf[arr.start + j | 0] = temp;
}
function _M0MPC15array12MutArrayView5sliceGUiiiiEE(arr, start, end) {
  const _bind = arr.end - arr.start | 0;
  if (start < 0 || (start > end || end > _bind)) {
    $panic();
  }
  return new _M0TPB12MutArrayViewGUiiiiEE(arr.buf, start + arr.start | 0, end + arr.start | 0);
}
function _M0MPC15array12MutArrayView14rev__in__placeGUiiiiEE(arr) {
  const len = arr.end - arr.start | 0;
  const mid_len = len / 2 | 0;
  let _tmp = 0;
  while (true) {
    const i = _tmp;
    if (i < mid_len) {
      const j = (len - i | 0) - 1 | 0;
      const temp = arr.buf[arr.start + i | 0];
      arr.buf[arr.start + i | 0] = arr.buf[arr.start + j | 0];
      arr.buf[arr.start + j | 0] = temp;
      _tmp = i + 1 | 0;
      continue;
    } else {
      return;
    }
  }
}
function _M0FPB17fixed__get__limit(len) {
  let _tmp = len;
  let _tmp$2 = 0;
  while (true) {
    const len$2 = _tmp;
    const limit = _tmp$2;
    if (len$2 > 0) {
      _tmp = len$2 / 2 | 0;
      _tmp$2 = limit + 1 | 0;
      continue;
    } else {
      return limit;
    }
  }
}
function _M0FPB23fixed__bubble__sort__byGUiiiiEE(arr, cmp) {
  const _bind = arr.end - arr.start | 0;
  let _tmp = 1;
  while (true) {
    const i = _tmp;
    if (i < _bind) {
      let _tmp$2 = i;
      while (true) {
        const j = _tmp$2;
        if (j > 0 && cmp(arr.buf[arr.start + (j - 1 | 0) | 0], arr.buf[arr.start + j | 0]) > 0) {
          _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, j, j - 1 | 0);
          _tmp$2 = j - 1 | 0;
          continue;
        } else {
          break;
        }
      }
      _tmp = i + 1 | 0;
      continue;
    } else {
      return;
    }
  }
}
function _M0FPB24fixed__choose__pivot__byN7sort__2S520GUiiiiEE(arr, cmp, swaps, a, b) {
  if (cmp(arr.buf[arr.start + a | 0], arr.buf[arr.start + b | 0]) > 0) {
    _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, a, b);
    swaps.val = swaps.val + 1 | 0;
    return;
  } else {
    return;
  }
}
function _M0FPB24fixed__choose__pivot__byN7sort__3S521GUiiiiEE(arr, cmp, swaps, a, b, c) {
  _M0FPB24fixed__choose__pivot__byN7sort__2S520GUiiiiEE(arr, cmp, swaps, a, b);
  _M0FPB24fixed__choose__pivot__byN7sort__2S520GUiiiiEE(arr, cmp, swaps, b, c);
  _M0FPB24fixed__choose__pivot__byN7sort__2S520GUiiiiEE(arr, cmp, swaps, a, b);
}
function _M0FPB24fixed__choose__pivot__byGUiiiiEE(arr, cmp) {
  const len = arr.end - arr.start | 0;
  const swaps = new _M0TPB8MutLocalGiE(0);
  const b = Math.imul(len / 4 | 0, 2) | 0;
  if (len >= 8) {
    const a = Math.imul(len / 4 | 0, 1) | 0;
    const c = Math.imul(len / 4 | 0, 3) | 0;
    if (len > 50) {
      _M0FPB24fixed__choose__pivot__byN7sort__3S521GUiiiiEE(arr, cmp, swaps, a - 1 | 0, a, a + 1 | 0);
      _M0FPB24fixed__choose__pivot__byN7sort__3S521GUiiiiEE(arr, cmp, swaps, b - 1 | 0, b, b + 1 | 0);
      _M0FPB24fixed__choose__pivot__byN7sort__3S521GUiiiiEE(arr, cmp, swaps, c - 1 | 0, c, c + 1 | 0);
    }
    _M0FPB24fixed__choose__pivot__byN7sort__3S521GUiiiiEE(arr, cmp, swaps, a, b, c);
  }
  if (swaps.val === 12) {
    _M0MPC15array12MutArrayView14rev__in__placeGUiiiiEE(arr);
    return { _0: (len - b | 0) - 1 | 0, _1: true };
  } else {
    return { _0: b, _1: swaps.val === 0 };
  }
}
function _M0FPB21fixed__sift__down__byGUiiiiEE(arr, index, cmp) {
  const len = arr.end - arr.start | 0;
  const half = len / 2 | 0;
  let _tmp = index;
  while (true) {
    const index$2 = _tmp;
    if (index$2 < half) {
      const left = (Math.imul(index$2, 2) | 0) + 1 | 0;
      const right = left + 1 | 0;
      const child = right < len && cmp(arr.buf[arr.start + left | 0], arr.buf[arr.start + right | 0]) < 0 ? right : left;
      if (cmp(arr.buf[arr.start + index$2 | 0], arr.buf[arr.start + child | 0]) >= 0) {
        return undefined;
      }
      _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, index$2, child);
      _tmp = child;
      continue;
    } else {
      return;
    }
  }
}
function _M0FPB21fixed__heap__sort__byGUiiiiEE(arr, cmp) {
  const len = arr.end - arr.start | 0;
  const _bind = len / 2 | 0;
  let _tmp = _bind - 1 | 0;
  let _tmp$2 = _bind > 0;
  while (true) {
    const i = _tmp;
    const _more = _tmp$2;
    if (_more) {
      _M0FPB21fixed__sift__down__byGUiiiiEE(arr, i, cmp);
      _tmp = i - 1 | 0;
      _tmp$2 = i > 0;
      continue;
    } else {
      break;
    }
  }
  let _tmp$3 = len - 1 | 0;
  let _tmp$4 = len > 1;
  while (true) {
    const i = _tmp$3;
    const _more = _tmp$4;
    if (_more) {
      _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, 0, i);
      _M0FPB21fixed__sift__down__byGUiiiiEE(_M0MPC15array12MutArrayView5sliceGUiiiiEE(arr, 0, i), 0, cmp);
      _tmp$3 = i - 1 | 0;
      _tmp$4 = i > 1;
      continue;
    } else {
      return;
    }
  }
}
function _M0FPB20fixed__partition__byGUiiiiEE(arr, cmp, pivot_index) {
  _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, pivot_index, (arr.end - arr.start | 0) - 1 | 0);
  const pivot = arr.buf[arr.start + ((arr.end - arr.start | 0) - 1 | 0) | 0];
  const _bind = (arr.end - arr.start | 0) - 1 | 0;
  let _tmp = 0;
  let _tmp$2 = 0;
  let _tmp$3 = true;
  while (true) {
    const j = _tmp;
    const i = _tmp$2;
    const partitioned = _tmp$3;
    if (j < _bind) {
      if (cmp(arr.buf[arr.start + j | 0], pivot) < 0) {
        if (i !== j) {
          _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, i, j);
          _tmp = j + 1 | 0;
          _tmp$2 = i + 1 | 0;
          _tmp$3 = false;
          continue;
        } else {
          _tmp = j + 1 | 0;
          _tmp$2 = i + 1 | 0;
          continue;
        }
      } else {
        _tmp = j + 1 | 0;
        continue;
      }
    } else {
      _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, i, (arr.end - arr.start | 0) - 1 | 0);
      return { _0: i, _1: partitioned };
    }
  }
}
function _M0FPB28fixed__try__bubble__sort__byGUiiiiEE(arr, cmp) {
  const _bind = arr.end - arr.start | 0;
  let _tmp = 1;
  let _tmp$2 = 0;
  while (true) {
    const i = _tmp;
    const tries = _tmp$2;
    if (i < _bind) {
      let sorted;
      let _tmp$3 = i;
      let _tmp$4 = true;
      while (true) {
        const j = _tmp$3;
        const sorted$2 = _tmp$4;
        if (j > 0 && cmp(arr.buf[arr.start + (j - 1 | 0) | 0], arr.buf[arr.start + j | 0]) > 0) {
          _M0MPC15array12MutArrayView4swapGUiiiiEE(arr, j, j - 1 | 0);
          _tmp$3 = j - 1 | 0;
          _tmp$4 = false;
          continue;
        } else {
          sorted = sorted$2;
          break;
        }
      }
      if (!sorted) {
        const tries$2 = tries + 1 | 0;
        if (tries$2 > 8) {
          return false;
        }
        _tmp = i + 1 | 0;
        _tmp$2 = tries$2;
        continue;
      } else {
        _tmp = i + 1 | 0;
        continue;
      }
    } else {
      return true;
    }
  }
}
function _M0FPB22fixed__quick__sort__byGUiiiiEE(arr, cmp, pred, limit) {
  let _tmp = limit;
  let _tmp$2 = arr;
  let _tmp$3 = pred;
  let _tmp$4 = true;
  let _tmp$5 = true;
  while (true) {
    const limit$2 = _tmp;
    const arr$2 = _tmp$2;
    const pred$2 = _tmp$3;
    const was_partitioned = _tmp$4;
    const balanced = _tmp$5;
    const len = arr$2.end - arr$2.start | 0;
    if (len <= 16) {
      if (len >= 2) {
        _M0FPB23fixed__bubble__sort__byGUiiiiEE(arr$2, cmp);
      }
      return undefined;
    }
    if (limit$2 === 0) {
      _M0FPB21fixed__heap__sort__byGUiiiiEE(arr$2, cmp);
      return undefined;
    }
    const _bind = _M0FPB24fixed__choose__pivot__byGUiiiiEE(arr$2, cmp);
    const _pivot_index = _bind._0;
    const _likely_sorted = _bind._1;
    if (was_partitioned && (balanced && _likely_sorted)) {
      if (_M0FPB28fixed__try__bubble__sort__byGUiiiiEE(arr$2, cmp)) {
        return undefined;
      }
    }
    const _bind$2 = _M0FPB20fixed__partition__byGUiiiiEE(arr$2, cmp, _pivot_index);
    const _pivot = _bind$2._0;
    const _partitioned = _bind$2._1;
    const _p = len - _pivot | 0;
    const balanced$2 = (_pivot > _p ? _p : _pivot) >= (len / 8 | 0);
    const limit$3 = !balanced$2 ? limit$2 - 1 | 0 : limit$2;
    if (pred$2 === undefined) {
    } else {
      const _Some = pred$2;
      const _p$2 = _Some;
      if (cmp(_p$2, arr$2.buf[arr$2.start + _pivot | 0]) === 0) {
        let i;
        let _tmp$6 = _pivot;
        while (true) {
          const i$2 = _tmp$6;
          if (i$2 < len && cmp(_p$2, arr$2.buf[arr$2.start + i$2 | 0]) === 0) {
            _tmp$6 = i$2 + 1 | 0;
            continue;
          } else {
            i = i$2;
            break;
          }
        }
        _tmp = limit$3;
        _tmp$2 = _M0MPC15array12MutArrayView5sliceGUiiiiEE(arr$2, i, len);
        _tmp$4 = _partitioned;
        _tmp$5 = balanced$2;
        continue;
      }
    }
    const left = _M0MPC15array12MutArrayView5sliceGUiiiiEE(arr$2, 0, _pivot);
    const right = _M0MPC15array12MutArrayView5sliceGUiiiiEE(arr$2, _pivot + 1 | 0, len);
    if ((left.end - left.start | 0) < (right.end - right.start | 0)) {
      _M0FPB22fixed__quick__sort__byGUiiiiEE(left, cmp, pred$2, limit$3);
      _tmp = limit$3;
      _tmp$2 = right;
      _tmp$3 = arr$2.buf[arr$2.start + _pivot | 0];
      _tmp$4 = _partitioned;
      _tmp$5 = balanced$2;
      continue;
    } else {
      _M0FPB22fixed__quick__sort__byGUiiiiEE(right, cmp, arr$2.buf[arr$2.start + _pivot | 0], limit$3);
      _tmp = limit$3;
      _tmp$2 = left;
      _tmp$4 = _partitioned;
      _tmp$5 = balanced$2;
      continue;
    }
  }
}
function _M0MPC15array12MutArrayView8sort__byGUiiiiEE(self, cmp) {
  _M0FPB22fixed__quick__sort__byGUiiiiEE(self, cmp, undefined, _M0FPB17fixed__get__limit(self.end - self.start | 0));
}
function _M0MPC15array5Array8sort__byGUiiiiEE(self, cmp) {
  const _bind = self.len;
  _M0MPC15array12MutArrayView8sort__byGUiiiiEE(new _M0TPB12MutArrayViewGUiiiiEE(self.buf, 0, _bind), cmp);
}
function _M0FPC14math3sin(_tmp) {
  return Math.sin(_tmp);
}
function _M0FPC14math3cos(_tmp) {
  return Math.cos(_tmp);
}
function _M0FP210zanderodev10actp__site4knotN4drawS620(canvas, pen, points, faces, yaw, pitch, phase) {
  const w = _M0FP210zanderodev10actp__site6number(canvas, "width");
  const h = _M0FP210zanderodev10actp__site6number(canvas, "height");
  const scale = _M0MPC16double6Double3min(w / 7.4, h / 7.45);
  const a = yaw.val + 0.45 * _M0FPC14math3sin(phase.val);
  const b = pitch.val + 0.22 * _M0FPC14math3sin(phase.val * 2);
  const _p = _M0MPC15array5Array20unsafe__make__uninitGUdddEE(points.len);
  const _p$2 = points.len;
  const _p$3 = points.buf;
  let _tmp = 0;
  while (true) {
    const _p$4 = _tmp;
    if (_p$4 < _p$2) {
      const _p$5 = _p$3[_p$4];
      const _p$6 = _p$5._0;
      const _p$7 = _p$5._1;
      const _p$8 = _p$5._2;
      const _p$9 = _p$8 * _M0FPC14math3cos(a) - _p$6 * _M0FPC14math3sin(a);
      const _p$10 = { _0: w / 2 + scale * (_p$6 * _M0FPC14math3cos(a) + _p$8 * _M0FPC14math3sin(a)), _1: h / 2 + scale * (_p$7 * _M0FPC14math3cos(b) - _p$9 * _M0FPC14math3sin(b)), _2: _p$9 * _M0FPC14math3cos(b) + _p$7 * _M0FPC14math3sin(b) };
      _p.buf[_p$4] = _p$10;
      _tmp = _p$4 + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  const pts = _p;
  _M0FP210zanderodev10actp__site5clear(pen, w, h);
  _M0MPC15array5Array8sort__byGUiiiiEE(faces, (f, g) => {
    const _bind = f._0;
    if (_bind < 0 || _bind >= pts.len) {
      $panic();
    }
    const _tmp$2 = pts.buf[_bind]._2;
    const _bind$2 = f._2;
    if (_bind$2 < 0 || _bind$2 >= pts.len) {
      $panic();
    }
    const _tmp$3 = _tmp$2 + pts.buf[_bind$2]._2;
    const _bind$3 = g._0;
    if (_bind$3 < 0 || _bind$3 >= pts.len) {
      $panic();
    }
    const _tmp$4 = pts.buf[_bind$3]._2;
    const _bind$4 = g._2;
    if (_bind$4 < 0 || _bind$4 >= pts.len) {
      $panic();
    }
    return $compare_float(_tmp$3, _tmp$4 + pts.buf[_bind$4]._2);
  });
  _M0FP210zanderodev10actp__site3set(pen, "lineWidth", String(_M0MPC16double6Double3max(scale * 0.012, 0.8)));
  _M0FP210zanderodev10actp__site3set(pen, "lineJoin", "round");
  _M0FP210zanderodev10actp__site3set(pen, "strokeStyle", "#be3510");
  const _bind = faces.len;
  const _bind$2 = faces.buf;
  let _tmp$2 = 0;
  while (true) {
    const _ = _tmp$2;
    if (_ < _bind) {
      const _foreach_element = _bind$2[_];
      const _i = _foreach_element._0;
      const _j = _foreach_element._1;
      const _k = _foreach_element._2;
      const _l = _foreach_element._3;
      _L: {
        if (_i < 0 || _i >= pts.len) {
          $panic();
        }
        const p = pts.buf[_i];
        if (_j < 0 || _j >= pts.len) {
          $panic();
        }
        const q = pts.buf[_j];
        if (_k < 0 || _k >= pts.len) {
          $panic();
        }
        const r = pts.buf[_k];
        if (_l < 0 || _l >= pts.len) {
          $panic();
        }
        const s = pts.buf[_l];
        if ((q._0 - p._0) * (s._1 - p._1) > (q._1 - p._1) * (s._0 - p._0)) {
          break _L;
        }
        _M0FP210zanderodev10actp__site3set(pen, "fillStyle", `hsl(15 100% ${String(_M0MPC16double6Double3min(75 + (p._2 + r._2) * 6, 96))}%)`);
        _M0FP210zanderodev10actp__site6action(pen, "beginPath");
        _M0FP210zanderodev10actp__site8draw__to(pen, "moveTo", p._0, p._1);
        _M0FP210zanderodev10actp__site8draw__to(pen, "lineTo", q._0, q._1);
        _M0FP210zanderodev10actp__site8draw__to(pen, "lineTo", r._0, r._1);
        _M0FP210zanderodev10actp__site8draw__to(pen, "lineTo", s._0, s._1);
        _M0FP210zanderodev10actp__site6action(pen, "closePath");
        _M0FP210zanderodev10actp__site6action(pen, "fill");
        _M0FP210zanderodev10actp__site6action(pen, "stroke");
        break _L;
      }
      _tmp$2 = _ + 1 | 0;
      continue;
    } else {
      return;
    }
  }
}
function _M0FP210zanderodev10actp__site4knotN6updateS621(_env) {
  const last = _env._11;
  const waiting = _env._10;
  const visible = _env._9;
  const running = _env._8;
  const pitch = _env._7;
  const yaw = _env._6;
  const faces = _env._5;
  const points = _env._4;
  const pen = _env._3;
  const canvas = _env._2;
  const phase = _env._1;
  const button = _env._0;
  _M0FP210zanderodev10actp__site3set(button, "textContent", running.val ? "Ⅱ Pause" : "▷ Play");
  if (running.val && (visible.val && !waiting.val)) {
    waiting.val = true;
    _M0FP210zanderodev10actp__site5frame((now) => {
      waiting.val = false;
      if (running.val && (visible.val && now - last.val >= 40)) {
        phase.val = phase.val + _M0MPC16double6Double3min(now - last.val, 100) * 0.00046;
        last.val = now;
        _M0FP210zanderodev10actp__site4knotN4drawS620(canvas, pen, points, faces, yaw, pitch, phase);
      }
      _M0FP210zanderodev10actp__site4knotN6updateS621(_env);
    });
    return;
  } else {
    return;
  }
}
function _M0FP210zanderodev10actp__site4knotN6rotateS622(_env, x, y) {
  const _env$2 = _env._8;
  const running = _env._7;
  const phase = _env._6;
  const faces = _env._5;
  const points = _env._4;
  const pen = _env._3;
  const canvas = _env._2;
  const pitch = _env._1;
  const yaw = _env._0;
  running.val = false;
  _M0FP210zanderodev10actp__site4knotN6updateS621(_env$2);
  yaw.val = yaw.val + x;
  pitch.val = pitch.val + y;
  _M0FP210zanderodev10actp__site4knotN4drawS620(canvas, pen, points, faces, yaw, pitch, phase);
}
function _M0FP210zanderodev10actp__site4knot(canvas, button) {
  const pen = _M0FP210zanderodev10actp__site3ctx(canvas);
  const points = new _M0TPB5ArrayGUdddEE([], 0);
  const faces = new _M0TPB5ArrayGUiiiiEE([], 0);
  let _tmp = 0;
  while (true) {
    const i = _tmp;
    if (i < 190) {
      const t = 6.28318530717958623 * (i + 0) / (190 + 0);
      const x = _M0FPC14math3sin(t) + 2 * _M0FPC14math3sin(2 * t);
      const y = _M0FPC14math3cos(t) - 2 * _M0FPC14math3cos(2 * t);
      const z = -_M0FPC14math3sin(3 * t);
      const dx = _M0FPC14math3cos(t) + 4 * _M0FPC14math3cos(2 * t);
      const dy = -_M0FPC14math3sin(t) + 4 * _M0FPC14math3sin(2 * t);
      const dz = -3 * _M0FPC14math3cos(3 * t);
      const d = Math.sqrt(dx * dx + dy * dy);
      const length = Math.sqrt(d * d + dz * dz);
      let _tmp$2 = 0;
      while (true) {
        const j = _tmp$2;
        if (j < 24) {
          const angle = 6.28318530717958623 * (j + 0) / (24 + 0);
          const u = 0.61 * _M0FPC14math3cos(angle);
          const v = 0.61 * _M0FPC14math3sin(angle);
          _M0MPC15array5Array4pushGUiiiiEE(points, { _0: x - u * dy / d - v * dx * dz / (d * length), _1: y + u * dx / d - v * dy * dz / (d * length), _2: z + v * d / length });
          const next = Math.imul((i + 1 | 0) % 190 | 0, 24) | 0;
          const k = (j + 1 | 0) % 24 | 0;
          _M0MPC15array5Array4pushGUiiiiEE(faces, { _0: (Math.imul(i, 24) | 0) + j | 0, _1: next + j | 0, _2: next + k | 0, _3: (Math.imul(i, 24) | 0) + k | 0 });
          _tmp$2 = j + 1 | 0;
          continue;
        } else {
          break;
        }
      }
      _tmp = i + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  const yaw = new _M0TPB8MutLocalGdE(-0.24);
  const pitch = new _M0TPB8MutLocalGdE(0.3);
  const phase = new _M0TPB8MutLocalGdE(0);
  const running = new _M0TPB8MutLocalGbE(!_M0FP210zanderodev10actp__site7reduced());
  const visible = new _M0TPB8MutLocalGbE(false);
  const waiting = new _M0TPB8MutLocalGbE(false);
  const last = new _M0TPB8MutLocalGdE(0);
  const _env = { _0: button, _1: phase, _2: canvas, _3: pen, _4: points, _5: faces, _6: yaw, _7: pitch, _8: running, _9: visible, _10: waiting, _11: last };
  _M0FP210zanderodev10actp__site10visibility(canvas, (v) => {
    visible.val = v;
    _M0FP210zanderodev10actp__site4knotN6updateS621(_env);
  });
  _M0FP210zanderodev10actp__site6resize(canvas, () => {
    const ratio = _M0MPC16double6Double3min(_M0FP210zanderodev10actp__site12pixel__ratio(), 2);
    let _bind_buf = ["Width", "Height"];
    let _bind_len = 2;
    const _bind = _bind_len;
    const _bind$2 = _bind_buf;
    let _tmp$2 = 0;
    while (true) {
      const _ = _tmp$2;
      if (_ < _bind) {
        const key = _bind$2[_];
        _M0FP210zanderodev10actp__site3set(canvas, _M0MPC16string6String9to__lower(key), _M0MPC13int3Int18to__string_2einner(_M0MPC16double6Double7to__int(_M0FP210zanderodev10actp__site6number(canvas, `client${key}`) * ratio), 10));
        _tmp$2 = _ + 1 | 0;
        continue;
      } else {
        break;
      }
    }
    _M0FP210zanderodev10actp__site4knotN4drawS620(canvas, pen, points, faces, yaw, pitch, phase);
  });
  _M0FP210zanderodev10actp__site6listen(button, "click", (_discard_) => {
    running.val = !running.val;
    _M0FP210zanderodev10actp__site4knotN6updateS621(_env);
  });
  const _env$2 = { _0: yaw, _1: pitch, _2: canvas, _3: pen, _4: points, _5: faces, _6: phase, _7: running, _8: _env };
  _M0FP210zanderodev10actp__site6listen(canvas, "pointerdown", (e) => {
    _M0FP210zanderodev10actp__site7capture(canvas, e);
  });
  _M0FP210zanderodev10actp__site6listen(canvas, "pointermove", (e) => {
    if (_M0FP210zanderodev10actp__site8captured(canvas, e)) {
      _M0FP210zanderodev10actp__site4knotN6rotateS622(_env$2, _M0FP210zanderodev10actp__site6number(e, "movementX") * 0.01, _M0FP210zanderodev10actp__site6number(e, "movementY") * 0.01);
      return;
    } else {
      return;
    }
  });
  _M0FP210zanderodev10actp__site6listen(canvas, "keydown", (e) => {
    const _bind = _M0FP210zanderodev10actp__site3get(e, "key");
    let delta;
    switch (_bind) {
      case "ArrowLeft": {
        delta = _M0FP210zanderodev10actp__site4knotN5tupleS623;
        break;
      }
      case "ArrowRight": {
        delta = _M0FP210zanderodev10actp__site4knotN5tupleS624;
        break;
      }
      case "ArrowUp": {
        delta = _M0FP210zanderodev10actp__site4knotN5tupleS625;
        break;
      }
      case "ArrowDown": {
        delta = _M0FP210zanderodev10actp__site4knotN5tupleS626;
        break;
      }
      default: {
        delta = _M0FP210zanderodev10actp__site4knotN5tupleS627;
      }
    }
    if (_M0IP016_24default__implPB2Eq10not__equalGUddEE(delta, _M0FP210zanderodev10actp__site4knotN5tupleS628)) {
      _M0FP210zanderodev10actp__site6action(e, "preventDefault");
      _M0FP210zanderodev10actp__site4knotN6rotateS622(_env$2, delta._0, delta._1);
      return;
    } else {
      return;
    }
  });
}
function _M0FP210zanderodev10actp__site7_2amainN6expandS740(btn, nav, opened) {
  _M0FP210zanderodev10actp__site9set__attr(btn, "aria-expanded", opened ? "true" : "false");
  _M0FP210zanderodev10actp__site6toggle(nav, "open", opened);
}
function _M0FP210zanderodev10actp__site7_2amainN8activateS741(tabs, i) {
  const _bind = tabs.len;
  const _bind$2 = tabs.buf;
  let _tmp = 0;
  while (true) {
    const j = _tmp;
    if (j < _bind) {
      const t = _bind$2[j];
      const _p = i === j;
      _M0FP210zanderodev10actp__site9set__attr(t, "aria-selected", _p ? "true" : "false");
      _M0FP210zanderodev10actp__site9set__attr(t, "tabindex", i === j ? "0" : "-1");
      _M0FP210zanderodev10actp__site4each(`#${_M0FP210zanderodev10actp__site4attr(t, "aria-controls")}`, (n) => {
        _M0FP210zanderodev10actp__site4hide(n, i !== j);
      });
      _tmp = j + 1 | 0;
      continue;
    } else {
      return;
    }
  }
}
(() => {
  _M0FP210zanderodev10actp__site4each("#menu-toggle", (btn) => {
    _M0FP210zanderodev10actp__site4each("#nav-links", (nav) => {
      _M0FP210zanderodev10actp__site6listen(btn, "click", (_discard_) => {
        const _p = _M0FP210zanderodev10actp__site4attr(btn, "aria-expanded");
        const _p$2 = "true";
        _M0FP210zanderodev10actp__site7_2amainN6expandS740(btn, nav, !(_p === _p$2));
      });
      _M0FP210zanderodev10actp__site4each("#nav-links a", (a) => {
        _M0FP210zanderodev10actp__site6listen(a, "click", (_discard_) => {
          _M0FP210zanderodev10actp__site7_2amainN6expandS740(btn, nav, false);
        });
      });
    });
  });
  const tabs = new _M0TPB5ArrayGRP210zanderodev10actp__site4NodeE([], 0);
  _M0FP210zanderodev10actp__site4each("[role=tab]", (n) => {
    _M0MPC15array5Array4pushGRP210zanderodev10actp__site4NodeE(tabs, n);
  });
  const _bind = tabs.len;
  const _bind$2 = tabs.buf;
  let _tmp = 0;
  while (true) {
    const idx = _tmp;
    if (idx < _bind) {
      const tab = _bind$2[idx];
      _M0FP210zanderodev10actp__site6listen(tab, "click", (_discard_) => {
        _M0FP210zanderodev10actp__site7_2amainN8activateS741(tabs, idx);
      });
      _M0FP210zanderodev10actp__site6listen(tab, "keydown", (e) => {
        const _bind$3 = _M0FP210zanderodev10actp__site3get(e, "key");
        let offset;
        switch (_bind$3) {
          case "ArrowRight": {
            offset = 1;
            break;
          }
          case "ArrowLeft": {
            offset = -1;
            break;
          }
          default: {
            offset = 0;
          }
        }
        if (offset !== 0) {
          _M0FP210zanderodev10actp__site6action(e, "preventDefault");
          const next = ((idx + tabs.len | 0) + offset | 0) % tabs.len | 0;
          _M0FP210zanderodev10actp__site7_2amainN8activateS741(tabs, next);
          if (next < 0 || next >= tabs.len) {
            $panic();
          }
          _M0FP210zanderodev10actp__site6action(tabs.buf[next], "focus");
          return;
        } else {
          return;
        }
      });
      _tmp = idx + 1 | 0;
      continue;
    } else {
      break;
    }
  }
  _M0FP210zanderodev10actp__site4each("#sec-filter", (input) => {
    _M0FP210zanderodev10actp__site6listen(input, "input", (_discard_) => {
      const q = _M0MPC16string6String9to__lower(_M0MPC16string10StringView9to__owned(_M0MPC16string6String4trim(_M0FP210zanderodev10actp__site3get(input, "value"), undefined)));
      _M0FP210zanderodev10actp__site4each("#sec-tbody tr", (row) => {
        _M0FP210zanderodev10actp__site4hide(row, !_M0MPC16string6String8contains(_M0MPC16string6String9to__lower(_M0FP210zanderodev10actp__site3get(row, "textContent")), new _M0TPC16string10StringView(q, 0, q.length)));
      });
    });
  });
  _M0FP210zanderodev10actp__site4each(".copy-btn", (btn) => {
    const label = _M0FP210zanderodev10actp__site3get(btn, "textContent");
    const seq = new _M0TPB8MutLocalGiE(0);
    _M0FP210zanderodev10actp__site6listen(btn, "click", (_discard_) => {
      _M0FP210zanderodev10actp__site4each(`#${_M0FP210zanderodev10actp__site4attr(btn, "data-copy-target")}`, (el) => {
        seq.val = seq.val + 1 | 0;
        const current = seq.val;
        _M0FP210zanderodev10actp__site4copy(_M0FP210zanderodev10actp__site3get(el, "textContent"), (ok) => {
          if (!ok) {
            _M0FP210zanderodev10actp__site12select__node(el);
          }
          _M0FP210zanderodev10actp__site3set(btn, "textContent", ok ? "Copied" : "Selected");
          _M0FP210zanderodev10actp__site4each("#copy-status", (n) => {
            _M0FP210zanderodev10actp__site3set(n, "textContent", ok ? "Copied to clipboard." : "Text selected. Use your device’s copy command.");
          });
          _M0FP210zanderodev10actp__site5later(1800, () => {
            if (seq.val === current) {
              _M0FP210zanderodev10actp__site3set(btn, "textContent", label);
              return;
            } else {
              return;
            }
          });
        });
      });
    });
  });
  _M0FP210zanderodev10actp__site4each("#knot", (canvas) => {
    _M0FP210zanderodev10actp__site4each("#motion", (button) => {
      _M0FP210zanderodev10actp__site4knot(canvas, button);
    });
  });
})();
