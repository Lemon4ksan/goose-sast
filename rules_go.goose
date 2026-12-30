// The language rules: the narrowing casts, the bidi characters, the
// asserts, the empty catch bodies and the time limits.
namespace sast;

// parse_mask_lit gives the non-negative value of a decimal or 0x hex
// integer literal, or -1 if it does not fit or is not a plain literal.
fn parse_mask_lit(text: const u8[:]) -> i64 {
    if text.len == 0 { return -1; }
    if text.len > 2 && text[0] == 48 && (text[1] == 120 || text[1] == 88) {
        if text.len > 18 { return -1; }
        var v: i64 = 0;
        var i: i64 = 2;
        while i < text.len {
            let c = text[i];
            var d: i64 = -1;
            if c >= 48 && c <= 57 { d = c - 48; }
            else if c >= 97 && c <= 102 { d = c - 87; }
            else if c >= 65 && c <= 70 { d = c - 55; }
            else { return -1; }
            if v > 576460752303423487 { return -1; }
            v = v * 16 + d;
            i = i + 1;
        }
        return v;
    }
    if text.len > 18 || !is_number_word(text) { return -1; }
    return number_value(text);
}

// target_mask_max gives the maximum non-negative bitmask guaranteed to
// fit without truncation in the target integer type.
fn target_mask_max(ty: const u8[:]) -> i64 {
    if ty == "i8" { return 127; }
    if ty == "u8" { return 255; }
    if ty == "i16" { return 32767; }
    if ty == "u16" { return 65535; }
    if ty == "i32" { return 2147483647; }
    if ty == "u32" { return 4294967295; }
    return -1;
}

// is_masked_for_target reports whether the expression immediately
// preceding `as!` at token i is parenthesized with a top-level bitwise
// AND against a literal mask that fits in ty (e.g. `(x & 0xFF) as! u8`).
fn is_masked_for_target(src: const u8[:], i: i64, ty: const u8[:]) -> bool {
    let limit = target_mask_max(ty);
    if limit < 0 || i <= 3 { return false; }
    if tk_kind[i - 1] != TK_OTHER || tok_of(src, i - 1) != ")" {
        return false;
    }
    // Check `( ... & <lit> )` or `( <lit> & ... )` at paren depth 1.
    var depth: i64 = 1;
    var k = i - 2;
    while k >= 0 && tk_line[k] >= tk_line[i] - 2 && i - k <= 32 {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == ")" {
                depth = depth + 1;
            } else if t == "(" {
                depth = depth - 1;
                if depth == 0 { return false; }
            } else if depth == 1 && t == "&" {
                // Reject logical &&.
                let is_and_and = (k > 0 && tk_kind[k - 1] == TK_OTHER
                    && tk_end[k - 1] == tk_start[k] && tok_of(src, k - 1) == "&")
                    || (k + 1 < tk_count && tk_kind[k + 1] == TK_OTHER
                    && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == "&");
                if !is_and_and {
                    if k + 1 < i - 1 && tk_kind[k + 1] == TK_NUMBER {
                        let m = parse_mask_lit(tok_of(src, k + 1));
                        if m >= 0 && m <= limit { return true; }
                    }
                    if k > 0 && tk_kind[k - 1] == TK_NUMBER {
                        let m = parse_mask_lit(tok_of(src, k - 1));
                        if m >= 0 && m <= limit { return true; }
                    }
                }
            }
        }
        k = k - 1;
    }
    return false;
}

// Integer type tags for local variable/parameter/const tracking in
// rule_cast (G109).
const INT_UNKNOWN: i64 = 0;
const INT_I8: i64 = 1;
const INT_U8: i64 = 2;
const INT_I16: i64 = 3;
const INT_U16: i64 = 4;
const INT_I32: i64 = 5;
const INT_U32: i64 = 6;
const INT_I64: i64 = 7;
const INT_U64: i64 = 8;

// int_type_of maps a Goose integer type name to its tag, or INT_UNKNOWN.
fn int_type_of(name: const u8[:]) -> i64 {
    if name == "i8" { return INT_I8; }
    if name == "u8" { return INT_U8; }
    if name == "i16" { return INT_I16; }
    if name == "u16" { return INT_U16; }
    if name == "i32" { return INT_I32; }
    if name == "u32" { return INT_U32; }
    if name == "i64" { return INT_I64; }
    if name == "u64" { return INT_U64; }
    return INT_UNKNOWN;
}

// int_width gives the bit width of an integer type tag, or 0 for unknown.
fn int_width(t: i64) -> i64 {
    if t == INT_I8 || t == INT_U8 { return 8; }
    if t == INT_I16 || t == INT_U16 { return 16; }
    if t == INT_I32 || t == INT_U32 { return 32; }
    if t == INT_I64 || t == INT_U64 { return 64; }
    return 0;
}

// Local variable, parameter, and constant type bindings for rule_cast.
// ty_after holds the token after which the binding is visible, so an
// initializer such as `let x: u8 = x as! u8;` still resolves the RHS to
// the outer binding.
var ty_tok: i64[>..] = [];
var ty_after: i64[>..] = [];
var ty_scope: i64[>..] = [];
var ty_base: i64[>..] = [];
var ty_dims: i64[>..] = [];

// TY_MAX is the most type bindings that one file may hold.
const TY_MAX: i64 = 4096;

fn ty_reset() {
    ty_tok.resize(0, 0);
    ty_after.resize(0, 0);
    ty_scope.resize(0, 0);
    ty_base.resize(0, 0);
    ty_dims.resize(0, 0);
}

fn ty_add(name_tok: i64, after_tok: i64, scope: i64, base: i64, dims: i64) {
    if ty_tok.len >= TY_MAX { return; }
    ty_tok.push(name_tok);
    ty_after.push(after_tok);
    ty_scope.push(scope);
    ty_base.push(base);
    ty_dims.push(dims);
}

// ty_lookup finds the newest visible binding of the identifier at use_tok.
fn ty_lookup(src: const u8[:], use_tok: i64) -> i64, i64 {
    let name = tok_of(src, use_tok);
    let scope = tk_scope[use_tok];
    var k = ty_tok.len - 1;
    while k >= 0 {
        if tok_of(src, ty_tok[k]) == name && ty_after[k] < use_tok
            && scope_sees(ty_scope[k], scope) {
            return ty_base[k], ty_dims[k];
        }
        k = k - 1;
    }
    return INT_UNKNOWN, 0;
}

// ty_parse_spec parses a type annotation starting at start (after ':') up
// to limit and returns (base_type, array_dims, end_tok).
fn ty_parse_spec(src: const u8[:], start: i64, limit: i64) -> i64, i64, i64 {
    var k = start;
    if k < limit && tk_kind[k] == TK_IDENT && tok_of(src, k) == "const" {
        k = k + 1;
    }
    var base = INT_UNKNOWN;
    var dims: i64 = 0;
    if k < limit && tk_kind[k] == TK_IDENT {
        base = int_type_of(tok_of(src, k));
        k = k + 1;
    }
    var ok = base != INT_UNKNOWN;
    var bdepth: i64 = 0;
    var pdepth: i64 = 0;
    var adepth: i64 = 0;
    while k < limit {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "[" {
                if bdepth == 0 && pdepth == 0 && adepth == 0 {
                    dims = dims + 1;
                }
                bdepth = bdepth + 1;
            } else if t == "]" {
                if bdepth > 0 { bdepth = bdepth - 1; }
            } else if bdepth == 0 {
                if t == "(" {
                    if pdepth == 0 && adepth == 0 { ok = false; }
                    pdepth = pdepth + 1;
                } else if t == ")" {
                    if pdepth == 0 && adepth == 0 { break; }
                    if pdepth > 0 { pdepth = pdepth - 1; }
                } else if t == "<" {
                    if pdepth == 0 && adepth == 0 { ok = false; }
                    adepth = adepth + 1;
                } else if t == ">" {
                    if adepth > 0 { adepth = adepth - 1; }
                } else if pdepth == 0 && adepth == 0 {
                    if t == "=" || t == ";" || t == "," || t == "{" {
                        break;
                    }
                    if t != "&" { ok = false; }
                }
            }
        } else if bdepth == 0 && pdepth == 0 && adepth == 0 {
            ok = false;
        }
        k = k + 1;
    }
    if !ok { return INT_UNKNOWN, 0, k; }
    return base, dims, k;
}

// ty_find_stmt_end locates the terminating ';' of a declaration starting at k.
fn ty_find_stmt_end(src: const u8[:], start: i64) -> i64 {
    var k = start;
    var pdepth: i64 = 0;
    var bdepth: i64 = 0;
    var cdepth: i64 = 0;
    while k < tk_count {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "(" { pdepth = pdepth + 1; }
            else if t == ")" { if pdepth > 0 { pdepth = pdepth - 1; } }
            else if t == "[" { bdepth = bdepth + 1; }
            else if t == "]" { if bdepth > 0 { bdepth = bdepth - 1; } }
            else if t == "{" { cdepth = cdepth + 1; }
            else if t == "}" {
                if cdepth == 0 && pdepth == 0 && bdepth == 0 {
                    if k > 0 { return k - 1; }
                    return 0;
                }
                if cdepth > 0 { cdepth = cdepth - 1; }
            } else if t == ";" && pdepth == 0 && bdepth == 0 && cdepth == 0 {
                return k;
            }
        }
        k = k + 1;
    }
    if tk_count > 0 { return tk_count - 1; }
    return 0;
}

// is_cast_keyword reports whether an identifier immediately preceding '('
// is a control/statement keyword rather than a function callee.
fn is_cast_keyword(w: const u8[:]) -> bool {
    return w == "return" || w == "if" || w == "else" || w == "while"
        || w == "for" || w == "guard" || w == "match" || w == "in"
        || w == "and" || w == "or" || w == "not" || w == "let"
        || w == "var" || w == "const";
}

// cast_indexed_type resolves `arr[...]` (or multi-dimensional `arr[i][j]`)
// ending at closing ']' token end. Returns (base_type, arr_tok), or
// (INT_UNKNOWN, -1) for slices (`..`), field accesses (`s.arr[i]`), or
// undeclared/dimension-mismatched arrays.
fn cast_indexed_type(src: const u8[:], end: i64) -> i64, i64 {
    var idx_dims: i64 = 0;
    var cur = end;
    while cur >= 0 && tk_kind[cur] == TK_OTHER && tok_of(src, cur) == "]" {
        var bdepth: i64 = 1;
        var k = cur - 1;
        while k >= 0 && cur - k <= 64 {
            if tk_kind[k] == TK_OTHER {
                let t = tok_of(src, k);
                if t == "]" { bdepth = bdepth + 1; }
                else if t == "[" {
                    bdepth = bdepth - 1;
                    if bdepth == 0 { break; }
                } else if bdepth == 1 && t == "." && k > 0
                    && tk_kind[k - 1] == TK_OTHER
                    && tk_end[k - 1] == tk_start[k]
                    && tok_of(src, k - 1) == "." {
                    // Slice expression `a[lo..hi]` is not a scalar element.
                    return INT_UNKNOWN, -1;
                }
            }
            k = k - 1;
        }
        if bdepth != 0 { return INT_UNKNOWN, -1; }
        idx_dims = idx_dims + 1;
        cur = k - 1;
    }
    if idx_dims == 0 || cur < 0 || tk_kind[cur] != TK_IDENT {
        return INT_UNKNOWN, -1;
    }
    if cur > 0 && tk_kind[cur - 1] == TK_OTHER {
        let p = tok_of(src, cur - 1);
        if p == "." || p == ":" { return INT_UNKNOWN, -1; }
    }
    let base, dims = ty_lookup(src, cur);
    if base != INT_UNKNOWN && dims == idx_dims { return base, cur; }
    return INT_UNKNOWN, -1;
}

// range_has_bool_op reports whether tokens [lo..hi] contain a top-level
// comparison, logical, assignment, or delimiter operator.
fn range_has_bool_op(src: const u8[:], lo: i64, hi: i64) -> bool {
    var pdepth: i64 = 0;
    var bdepth: i64 = 0;
    var k = lo;
    while k <= hi {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "(" { pdepth = pdepth + 1; }
            else if t == ")" { if pdepth > 0 { pdepth = pdepth - 1; } }
            else if t == "[" { bdepth = bdepth + 1; }
            else if t == "]" { if bdepth > 0 { bdepth = bdepth - 1; } }
            else if pdepth == 0 && bdepth == 0 {
                if t == "=" || t == "," || t == ";" { return true; }
                if t == "!" && k + 1 <= hi && tk_kind[k + 1] == TK_OTHER
                    && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == "=" {
                    return true;
                }
                if t == "&" && k + 1 <= hi && tk_kind[k + 1] == TK_OTHER
                    && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == "&" {
                    return true;
                }
                if t == "|" && k + 1 <= hi && tk_kind[k + 1] == TK_OTHER
                    && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == "|" {
                    return true;
                }
                if t == "<" {
                    if k + 1 <= hi && tk_kind[k + 1] == TK_OTHER
                        && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == "<" {
                        k = k + 2;
                        continue;
                    }
                    return true;
                }
                if t == ">" {
                    if k + 1 <= hi && tk_kind[k + 1] == TK_OTHER
                        && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == ">" {
                        k = k + 2;
                        continue;
                    }
                    return true;
                }
            }
        }
        k = k + 1;
    }
    return false;
}

// cast_find_open_paren finds the matching '(' for closing ')' at end,
// returning -1 if unbalanced, too far, or if '(' belongs to a call.
fn cast_find_open_paren(src: const u8[:], end: i64) -> i64 {
    var depth: i64 = 1;
    var open = end - 1;
    while open >= 0 && end - open <= 64 {
        if tk_kind[open] == TK_OTHER {
            let t = tok_of(src, open);
            if t == ")" { depth = depth + 1; }
            else if t == "(" {
                depth = depth - 1;
                if depth == 0 { break; }
            }
        }
        open = open - 1;
    }
    if depth != 0 { return -1; }
    if open > 0 && tk_kind[open - 1] == TK_IDENT
        && !is_cast_keyword(tok_of(src, open - 1)) {
        return -1;
    }
    if open > 0 && tk_kind[open - 1] == TK_OTHER {
        let prev = tok_of(src, open - 1);
        if prev == ")" || prev == "]" { return -1; }
    }
    return open;
}

// cast_atom_type resolves a primary operand (identifier, indexed array,
// or parenthesized primary / explicit cast) spanning [need_lo..end].
// When need_lo >= 0, the matched primary must start exactly at need_lo.
fn cast_atom_type(src: const u8[:], need_lo: i64, end: i64) -> i64 {
    var lo = need_lo;
    var hi = end;
    var peels: i64 = 0;
    while hi >= 0 && peels < 8 && tk_kind[hi] == TK_OTHER
        && tok_of(src, hi) == ")" {
        let open = cast_find_open_paren(src, hi);
        if open < 0 || open + 1 >= hi { return INT_UNKNOWN; }
        if lo >= 0 && open != lo { return INT_UNKNOWN; }
        lo = open + 1;
        hi = hi - 1;
        if hi - lo >= 3 && tk_kind[hi - 2] == TK_IDENT
            && tok_of(src, hi - 2) == "as" && tk_kind[hi - 1] == TK_OTHER
            && tok_of(src, hi - 1) == "!" && tk_kind[hi] == TK_IDENT
            && !range_has_bool_op(src, lo, hi - 3) {
            return int_type_of(tok_of(src, hi));
        }
        peels = peels + 1;
    }
    if hi < 0 { return INT_UNKNOWN; }
    if tk_kind[hi] == TK_IDENT {
        if lo >= 0 && lo != hi { return INT_UNKNOWN; }
        if hi > 0 && tk_kind[hi - 1] == TK_OTHER {
            let p = tok_of(src, hi - 1);
            if p == "." || p == ":" { return INT_UNKNOWN; }
        }
        let base, dims = ty_lookup(src, hi);
        if dims == 0 { return base; }
        return INT_UNKNOWN;
    }
    if tk_kind[hi] == TK_OTHER && tok_of(src, hi) == "]" {
        let base, arr_tok = cast_indexed_type(src, hi);
        if lo >= 0 && arr_tok != lo { return INT_UNKNOWN; }
        return base;
    }
    return INT_UNKNOWN;
}

// cast_span_type resolves the integer type of a parenthesized token
// span [lo..hi], handling primary expressions, explicit casts, and
// same-width arithmetic/bitwise combinations without recursion.
fn cast_span_type(src: const u8[:], lo: i64, hi: i64) -> i64 {
    if lo > hi { return INT_UNKNOWN; }
    if range_has_bool_op(src, lo, hi) { return INT_UNKNOWN; }
    // Explicit cast `( ... as! T )` yields T.
    if hi - lo >= 3 && tk_kind[hi - 2] == TK_IDENT && tok_of(src, hi - 2) == "as"
        && tk_kind[hi - 1] == TK_OTHER && tok_of(src, hi - 1) == "!"
        && tk_kind[hi] == TK_IDENT {
        return int_type_of(tok_of(src, hi));
    }
    var best = INT_UNKNOWN;
    var pdepth: i64 = 0;
    var bdepth: i64 = 0;
    var seg_start = lo;
    var k = lo;
    while k <= hi + 1 {
        var is_sep = k > hi;
        var step: i64 = 1;
        if !is_sep && tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "(" { pdepth = pdepth + 1; }
            else if t == ")" { if pdepth > 0 { pdepth = pdepth - 1; } }
            else if t == "[" { bdepth = bdepth + 1; }
            else if t == "]" { if bdepth > 0 { bdepth = bdepth - 1; } }
            else if pdepth == 0 && bdepth == 0 {
                if t == "+" || t == "-" || t == "*" || t == "/"
                    || t == "%" || t == "&" || t == "|" || t == "^" {
                    is_sep = true;
                } else if (t == "<" || t == ">") && k + 1 <= hi
                    && tk_kind[k + 1] == TK_OTHER
                    && tk_start[k + 1] == tk_end[k] && tok_of(src, k + 1) == t {
                    is_sep = true;
                    step = 2;
                }
            }
        }
        if is_sep {
            var s = seg_start;
            let e = k - 1;
            while s <= e && tk_kind[s] == TK_OTHER {
                let ut = tok_of(src, s);
                if ut == "+" || ut == "-" || ut == "~" { s = s + 1; }
                else { break; }
            }
            if s <= e {
                if !(s == e && tk_kind[s] == TK_NUMBER) {
                    let ot = cast_atom_type(src, s, e);
                    if ot == INT_UNKNOWN { return INT_UNKNOWN; }
                    if int_width(ot) > int_width(best) { best = ot; }
                }
            }
            seg_start = k + step;
            k = k + step;
            continue;
        }
        k = k + 1;
    }
    return best;
}

// cast_lhs_type gives the known integer type of the operand immediately
// preceding `as!` (ending at token end), or INT_UNKNOWN.
fn cast_lhs_type(src: const u8[:], end: i64) -> i64 {
    if end < 0 { return INT_UNKNOWN; }
    if tk_kind[end] == TK_OTHER && tok_of(src, end) == ")" {
        var lo: i64 = -1;
        var hi = end;
        var peels: i64 = 0;
        while hi >= 0 && peels < 8 && tk_kind[hi] == TK_OTHER
            && tok_of(src, hi) == ")" {
            let open = cast_find_open_paren(src, hi);
            if open < 0 || open + 1 >= hi { return INT_UNKNOWN; }
            if lo >= 0 && open != lo { break; }
            lo = open + 1;
            hi = hi - 1;
            peels = peels + 1;
        }
        if lo < 0 || lo > hi { return INT_UNKNOWN; }
        return cast_span_type(src, lo, hi);
    }
    return cast_atom_type(src, -1, end);
}

// ty_record_decl records local/global `let`, `var`, and `const` type
// bindings starting at start (the first name token) and returns the
// token at '=' or ';' so rule_cast still inspects any cast in the RHS.
fn ty_record_decl(src: const u8[:], start: i64) -> i64 {
    var names: i64[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var bases: i64[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var dims_a: i64[16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    var count: i64 = 0;
    var j = start;
    while j < tk_count && tk_kind[j] == TK_IDENT {
        let name = j;
        var base = INT_UNKNOWN;
        var dims: i64 = 0;
        var end = j + 1;
        if j + 1 < tk_count && is_single_colon(src, j + 1) {
            base, dims, end = ty_parse_spec(src, j + 2, tk_count);
        }
        if count < 16 {
            names[count] = name;
            bases[count] = base;
            dims_a[count] = dims;
            count = count + 1;
        }
        j = end;
        if j < tk_count && tk_kind[j] == TK_OTHER && tok_of(src, j) == "," {
            j = j + 1;
        } else {
            break;
        }
    }
    let stmt_end = ty_find_stmt_end(src, j);
    // Lightweight RHS inference for untyped single bindings such as
    // `let b = a;`, `let b = arr[i];`, or `let b = x as! u8;`.
    if count == 1 && bases[0] == INT_UNKNOWN && j < tk_count
        && is_assign_eq(src, j) && j + 1 < stmt_end {
        let rlo = j + 1;
        let rhi = stmt_end - 1;
        if rlo == rhi && tk_kind[rlo] == TK_IDENT {
            let ib, id = ty_lookup(src, rlo);
            bases[0] = ib;
            dims_a[0] = id;
        } else if tk_kind[rhi] == TK_OTHER && tok_of(src, rhi) == "]" {
            let ib, arr_tok = cast_indexed_type(src, rhi);
            if ib != INT_UNKNOWN && arr_tok == rlo {
                bases[0] = ib;
                dims_a[0] = 0;
            }
        } else if rhi - rlo >= 3 && tk_kind[rhi - 2] == TK_IDENT
            && tok_of(src, rhi - 2) == "as" && tk_kind[rhi - 1] == TK_OTHER
            && tok_of(src, rhi - 1) == "!" && tk_kind[rhi] == TK_IDENT
            && !range_has_bool_op(src, rlo, rhi - 3) {
            bases[0] = int_type_of(tok_of(src, rhi));
            dims_a[0] = 0;
        }
    }
    var m: i64 = 0;
    while m < count {
        ty_add(names[m], stmt_end, tk_scope[names[m]], bases[m], dims_a[m]);
        m = m + 1;
    }
    return j;
}

// ty_record_fn_params records typed parameters of a `fn` declaration into
// the function body's scope so parameters never leak across functions.
fn ty_record_fn_params(src: const u8[:], fn_tok: i64) {
    var k = fn_tok + 1;
    if k >= tk_count || tk_kind[k] != TK_IDENT { return; }
    k = k + 1;
    if k + 1 < tk_count && tk_kind[k] == TK_OTHER && tok_of(src, k) == "."
        && tk_kind[k + 1] == TK_IDENT {
        k = k + 2;
    }
    if k < tk_count && tk_kind[k] == TK_OTHER && tok_of(src, k) == "<" {
        var adepth: i64 = 1;
        k = k + 1;
        while k < tk_count && adepth > 0 {
            if tk_kind[k] == TK_OTHER {
                let t = tok_of(src, k);
                if t == "<" { adepth = adepth + 1; }
                else if t == ">" { adepth = adepth - 1; }
            }
            k = k + 1;
        }
    }
    if k >= tk_count || tk_kind[k] != TK_OTHER || tok_of(src, k) != "(" {
        return;
    }
    let lparen = k;
    var pdepth: i64 = 1;
    k = lparen + 1;
    while k < tk_count && pdepth > 0 {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "(" { pdepth = pdepth + 1; }
            else if t == ")" { pdepth = pdepth - 1; }
        }
        k = k + 1;
    }
    if pdepth != 0 { return; }
    let rparen = k - 1;
    // Find the opening '{' of the function body; stop on ';' (extern/proto).
    var brace: i64 = -1;
    var bdepth: i64 = 0;
    var r_pdepth: i64 = 0;
    var scan = rparen + 1;
    while scan < tk_count && scan - rparen <= 64 {
        if tk_kind[scan] == TK_OTHER {
            let t = tok_of(src, scan);
            if t == "(" { r_pdepth = r_pdepth + 1; }
            else if t == ")" { if r_pdepth > 0 { r_pdepth = r_pdepth - 1; } }
            else if t == "[" { bdepth = bdepth + 1; }
            else if t == "]" { if bdepth > 0 { bdepth = bdepth - 1; } }
            else if r_pdepth == 0 && bdepth == 0 {
                if t == "{" { brace = scan; break; }
                if t == ";" || t == "}" { return; }
            }
        }
        scan = scan + 1;
    }
    if brace < 0 || brace + 1 >= tk_count { return; }
    if tk_kind[brace + 1] == TK_OTHER && tok_of(src, brace + 1) == "}" {
        return;
    }
    let body_scope = tk_scope[brace + 1];
    var p = lparen + 1;
    while p < rparen {
        if tk_kind[p] == TK_IDENT && p + 1 < rparen
            && is_single_colon(src, p + 1) {
            let base, dims, end = ty_parse_spec(src, p + 2, rparen);
            ty_add(p, p, body_scope, base, dims);
            p = end;
            if p < rparen && tk_kind[p] == TK_OTHER && tok_of(src, p) == "," {
                p = p + 1;
            }
        } else {
            p = p + 1;
        }
    }
}

// ty_record_for_var records the element type of `for [&] x in arr { ... }`
// inside the loop body scope.
fn ty_record_for_var(src: const u8[:], for_tok: i64) {
    var k = for_tok + 1;
    if k < tk_count && tk_kind[k] == TK_OTHER && tok_of(src, k) == "&" {
        k = k + 1;
    }
    if k >= tk_count || tk_kind[k] != TK_IDENT { return; }
    let v_tok = k;
    k = k + 1;
    if k >= tk_count || tk_kind[k] != TK_IDENT || tok_of(src, k) != "in" {
        return;
    }
    k = k + 1;
    if k >= tk_count || tk_kind[k] != TK_IDENT { return; }
    let arr_tok = k;
    var brace: i64 = -1;
    var scan = arr_tok + 1;
    while scan < tk_count && scan - arr_tok <= 16 {
        if tk_kind[scan] == TK_OTHER {
            let t = tok_of(src, scan);
            if t == "{" { brace = scan; break; }
            if t == ";" || t == "}" { return; }
        }
        scan = scan + 1;
    }
    if brace < 0 || brace + 1 >= tk_count { return; }
    if tk_kind[brace + 1] == TK_OTHER && tok_of(src, brace + 1) == "}" {
        return;
    }
    let body_scope = tk_scope[brace + 1];
    var eb = INT_UNKNOWN;
    var ed: i64 = 0;
    if !(arr_tok + 1 < tk_count && tk_kind[arr_tok + 1] == TK_OTHER
        && tok_of(src, arr_tok + 1) == ".") {
        let ab, ad = ty_lookup(src, arr_tok);
        if ab != INT_UNKNOWN && ad >= 1 {
            eb = ab;
            ed = ad - 1;
        }
    }
    ty_add(v_tok, v_tok, body_scope, eb, ed);
}

// rule_cast runs G109: an `as!` cast whose target type is a smaller
// integer type. G115 is the alias. Expressions explicitly masked to fit
// the target type (such as `(x & 0xFF) as! u8`), widening casts
// (`u8 as! u32`), and same-width sign conversions (`i32 as! u32`) are
// skipped.
fn rule_cast(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let g109 = reg_must("G109");
    ty_reset();
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT {
            let w = tok_of(src, i);
            if w == "fn" {
                ty_record_fn_params(src, i);
            } else if (w == "let" || w == "var" || w == "const")
                && i + 1 < tk_count && tk_kind[i + 1] == TK_IDENT {
                let end = ty_record_decl(src, i + 1);
                if end > i { i = end - 1; }
            } else if w == "for" {
                ty_record_for_var(src, i);
            } else if w == "as"
                && i + 1 < tk_count && tk_kind[i + 1] == TK_OTHER
                && tok_of(src, i + 1) == "!"
                && i + 2 < tk_count && tk_kind[i + 2] == TK_IDENT {
                let ty = tok_of(src, i + 2);
                if (ty == "i8" || ty == "i16" || ty == "i32" || ty == "u8"
                    || ty == "u16" || ty == "u32")
                    && !is_masked_for_target(src, i, ty) {
                    let dst_ty = int_type_of(ty);
                    let src_ty = cast_lhs_type(src, i - 1);
                    let safe = src_ty != INT_UNKNOWN
                        && int_width(src_ty) <= int_width(dst_ty);
                    if !safe {
                        rep(out, g109, file_idx, tk_line[i],
                            tok_col_of(src, tk_start[i]));
                    }
                }
            }
        }
        i = i + 1;
    }
}

// rule_bidi runs G116: a bidirectional control character anywhere in
// the source. B613 is the alias.
fn rule_bidi(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let g116 = reg_must("G116");
    var i: i64 = 0;
    var line: i64 = 1;
    var col: i64 = 1;
    while i < src.len {
        let b = src[i];
        // The bidi controls start with the byte 226 (0xE2) and sit in the
        // ranges U+202A to U+202E and U+2066 to U+2069. The Arabic letter
        // mark U+061C also reports. The plain marks U+200E and U+200F do
        // not report, because real right-to-left text holds them.
        if b == 226 && i + 2 < src.len {
            let m = src[i + 1];
            let l = src[i + 2];
            let marks = (m == 0x80 && l >= 0xAA && l <= 0xAE)
                || (m == 0x81 && l >= 0xA6 && l <= 0xA9);
            if marks {
                rep(out, g116, file_idx, line, col);
            }
        } else if b == 216 && i + 1 < src.len && src[i + 1] == 156
            && i + 2 < src.len && src[i + 2] >= 156 && src[i + 2] <= 159 {
            // U+061C, the Arabic letter mark, in 0xD8 0x9C to 0xD8 0x9F.
            rep(out, g116, file_idx, line, col);
        }
        if b == 10 { line = line + 1; col = 1; } else { col = col + 1; }
        i = i + 1;
    }
}

// in_test_file reports whether the path names a test file.
fn in_test_file(path: const u8[:]) -> bool {
    var low: u8[>..] = [];
    lower_of(path, low);
    return has_word(low[..], "test");
}

// rule_assert runs B101: an assert call in a file that is not a test.
fn rule_assert(path: const u8[:], src: const u8[:],
               file_idx: i64, out: Finding[>..]&) {
    if in_test_file(path) { return; }
    let b101 = reg_must("B101");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && tok_of(src, i) == "assert"
            && i + 1 < tk_count && tk_kind[i + 1] == TK_OTHER
            && tok_of(src, i + 1) == "(" {
            rep(out, b101, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
        }
        i = i + 1;
    }
}

// rule_emptycatch runs B110: a try call whose trailing block holds no
// token. B112 is the alias. The lexer gives each colon as one token, so
// the qualified name holds two.
fn rule_emptycatch(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let b110 = reg_must("B110");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && tok_of(src, i) == "try"
            && i > 2 && tk_kind[i - 1] == TK_OTHER && tok_of(src, i - 1) == ":"
            && tk_kind[i - 2] == TK_OTHER && tok_of(src, i - 2) == ":"
            && tk_kind[i - 3] == TK_IDENT && tok_of(src, i - 3) == "exception" {
            // Find the last brace of the line group that follows.
            var k = i + 1;
            var opened = -1;
            while k < tk_count && tk_line[k] <= tk_line[i] + 40 {
                if tk_kind[k] == TK_OTHER && tok_of(src, k) == "{" {
                    opened = k;
                } else if opened >= 0 && tk_kind[k] == TK_OTHER
                    && tok_of(src, k) == "}" {
                    // The block holds a token when the open sits before
                    // the close in the token list.
                    if opened + 1 == k {
                        rep(out, b110, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
                    }
                    break;
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
}

// rule_timeout runs B113: a wait call whose time limit is a literal 0.
fn rule_timeout(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let b113 = reg_must("B113");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && tok_of(src, i) == "wait"
            && i + 1 < tk_count && tk_kind[i + 1] == TK_OTHER
            && tok_of(src, i + 1) == "(" {
            // The second argument is the limit. A literal 0 is the
            // missing limit.
            var depth: i64 = 0;
            var commas: i64 = 0;
            var k = i + 2;
            while k < tk_count && tk_line[k] <= tk_line[i] + 4 {
                if tk_kind[k] == TK_OTHER {
                    let ch = tok_of(src, k);
                    if ch == "(" { depth = depth + 1; }
                    else if ch == ")" {
                        depth = depth - 1;
                        if depth < 0 { break; }
                    }
                    else if ch == "," && depth == 0 { commas = commas + 1; }
                }
                if tk_kind[k] == TK_NUMBER && commas == 1 && depth == 0
                    && tok_of(src, k) == "0" {
                    rep(out, b113, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
}

// rule_extern runs G103: an extern declaration binds code that the
// type checker cannot see.
fn rule_extern(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let idx = reg_must("G103");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && tok_of(src, i) == "extern"
            && i + 1 < tk_count && tk_kind[i + 1] == TK_STRING {
            rep(out, idx, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
        }
        i = i + 1;
    }
}

// rule_secretjson runs G117: a secret-named identifier on the line of
// a call to a JSON writer.
fn rule_secretjson(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let idx = reg_must("G117");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && tok_of(src, i) == "json"
            && i + 3 < tk_count && tok_of(src, i + 1) == ":"
            && tok_of(src, i + 2) == ":" && tk_kind[i + 3] == TK_IDENT
            && has_word(tok_of(src, i + 3), "format") {
            var k = i + 4;
            while k < tk_count && tk_line[k] == tk_line[i] {
                if tk_kind[k] == TK_IDENT
                    && secret_class(tok_of(src, k)) != SECRET_NONE {
                    rep(out, idx, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
                    break;
                }
                k = k + 1;
            }
        }
        i = i + 1;
    }
}

// is_bool_call reports whether the name is a call that gives a bool. The
// file calls and the process calls give one.
fn is_bool_call(name: const u8[:]) -> bool {
    return name == "write_file" || name == "append_file"
        || name == "delete_file" || name == "rename_file"
        || name == "make_dir" || name == "file_exists"
        || name == "is_dir" || name == "write_file_atomic";
}

// rule_dropped runs G104: a call that gives a bool, and whose result
// nobody reads. The result is dropped when the call sits alone on its
// statement.
fn rule_dropped(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let idx = reg_must("G104");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && is_bool_call(tok_of(src, i))
            && i + 1 < tk_count && tk_kind[i + 1] == TK_OTHER
            && tok_of(src, i + 1) == "(" {
            // Find the end of the call.
            var depth: i64 = 0;
            var k = i + 1;
            var end = i + 1;
            while k < tk_count && tk_line[k] <= tk_line[i] + 8 {
                if tk_kind[k] == TK_OTHER {
                    let ch = tok_of(src, k);
                    if ch == "(" { depth = depth + 1; }
                    else if ch == ")" {
                        depth = depth - 1;
                        if depth == 0 { end = k; break; }
                    }
                }
                k = k + 1;
            }
            // A result is used when the statement binds it, guards on
            // it or returns it. A call that stands alone drops it.
            var used = false;
            var j = i - 1;
            while j >= 0 && tk_line[j] >= tk_line[i] - 2 && i - j <= 8 {
                if tk_kind[j] == TK_OTHER {
                    let ch = tok_of(src, j);
                    if ch == "=" || ch == ":" || ch == "&&" || ch == "||" {
                        used = true;
                        break;
                    }
                }
                if tk_kind[j] == TK_IDENT {
                    let w = tok_of(src, j);
                    if w == "if" || w == "guard" || w == "return"
                        || w == "while" || w == "and" || w == "or" {
                        used = true;
                        break;
                    }
                }
                j = j - 1;
            }
            if used { i = end; continue; }
            if end + 1 < tk_count {
                let next = tk_kind[end + 1];
                let nxt = tok_of(src, end + 1);
                if next == TK_OTHER && (nxt == ";" || nxt == ")" || nxt == ",") {
                    rep(out, idx, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
                }
            }
        }
        i = i + 1;
    }
}

// is_number_word reports whether the text is a decimal number.
fn is_number_word(text: const u8[:]) -> bool {
    if text.len == 0 { return false; }
    var i: i64 = 0;
    while i < text.len {
        if text[i] < 48 || text[i] > 57 { return false; }
        i = i + 1;
    }
    return true;
}

// number_value gives the value of a decimal number.
fn number_value(text: const u8[:]) -> i64 {
    var v: i64 = 0;
    var i: i64 = 0;
    while i < text.len {
        v = v * 10 + (text[i] - 48);
        i = i + 1;
    }
    return v;
}

// The bindings of the names of the file that the scanner holds now.
// Each entry holds the token of the name, the scope that binds it and
// the length of the array. A length of -1 means that the name holds no
// fixed array of a known length.
var bound_tok: i64[>..] = [];
var bound_scope: i64[>..] = [];
var bound_len: i64[>..] = [];

// BOUND_MAX is the most bindings that one file may hold.
const BOUND_MAX: i64 = 4096;

// bound_reset empties the binding table.
fn bound_reset() {
    bound_tok.resize(0, 0);
    bound_scope.resize(0, 0);
    bound_len.resize(0, 0);
}

// bound_add records one binding of a name.
fn bound_add(name_tok: i64, scope: i64, length: i64) {
    if bound_tok.len >= BOUND_MAX { return; }
    bound_tok.push(name_tok);
    bound_scope.push(scope);
    bound_len.push(length);
}

// bound_type gives the length of the fixed array that the type at the
// token i names, and the token after the type. A length of -1 means
// that the type names no fixed array of a known length. The length is
// the number in the last bracket pair of the type.
fn bound_type(src: const u8[:], i: i64) -> i64, i64 {
    var depth: i64 = 0;
    var open: i64 = -1;
    var length: i64 = -1;
    var end = tk_count;
    var k = i;
    while k < tk_count {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "[" {
                if depth == 0 { open = k; }
                depth = depth + 1;
            } else if t == "]" {
                if depth > 0 {
                    depth = depth - 1;
                    if depth == 0 {
                        // The last closed pair decides the length.
                        length = -1;
                        if k == open + 2 && tk_kind[open + 1] == TK_NUMBER {
                            let text = tok_of(src, open + 1);
                            if is_number_word(text) && text.len <= 18 {
                                length = number_value(text);
                            }
                        }
                    }
                }
            } else if depth == 0 && (t == "=" || t == ";" || t == "," || t == ")") {
                end = k;
                break;
            }
        }
        k = k + 1;
    }
    return length, end;
}

// bound_decl records the bindings of a declaration. The names sit
// after the let or the var. A name with a type takes the length of
// the fixed array that the type names. A name without a type holds
// no length, and it hides an older array of the same name.
fn bound_decl(src: const u8[:], i: i64) -> i64 {
    var j = i;
    var length: i64 = -1;
    var end: i64 = 0;
    while j < tk_count && tk_kind[j] == TK_IDENT {
        let name = j;
        length = -1;
        end = j + 1;
        if j + 1 < tk_count && tk_kind[j + 1] == TK_OTHER
           && tok_of(src, j + 1) == ":" {
            length, end = bound_type(src, j + 2);
        }
        bound_add(name, tk_scope[name], length);
        j = end;
        if j < tk_count && tk_kind[j] == TK_OTHER && tok_of(src, j) == "," {
            j = j + 1;
        } else {
            break;
        }
    }
    return j;
}

// bound_check reports an index use that lies outside the array that
// the name holds. The binding of the name is the last one before the
// use, in token order, that the scope of the use can see.
fn bound_check(src: const u8[:], name_tok: i64, num_tok: i64, neg: bool,
               idx: i64, file_idx: i64, out: Finding[>..]&) {
    // The name is the cheap test, so it comes before the scope walk.
    let name = tok_of(src, name_tok);
    let scope = tk_scope[name_tok];
    var length: i64 = -1;
    var k = bound_tok.len - 1;
    while k >= 0 {
        if tok_of(src, bound_tok[k]) == name && bound_tok[k] < name_tok
           && scope_sees(bound_scope[k], scope) {
            length = bound_len[k];
            break;
        }
        k = k - 1;
    }
    if length < 0 { return; }
    let text = tok_of(src, num_tok);
    if !is_number_word(text) { return; }
    // A literal of more than 18 digits lies outside; it is never parsed.
    var outside = text.len > 18;
    if !outside {
        let n = number_value(text);
        // A minus sign before zero is zero, so it stays inside.
        outside = n >= length;
        if neg { outside = n != 0; }
    }
    if !outside { return; }
    rep(out, idx, file_idx, tk_line[num_tok], tok_col_of(src, tk_start[num_tok]));
}

// rule_bounds runs G602: a constant index that lies outside a fixed
// array. The rule reads the length of the array from its declaration
// and the index from the use.
fn rule_bounds(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let idx = reg_must("G602");
    bound_reset();
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT {
            let w = tok_of(src, i);
            if (w == "let" || w == "var") && i + 1 < tk_count
               && tk_kind[i + 1] == TK_IDENT {
                // A declaration binds its names.
                let end = bound_decl(src, i + 1);
                i = end - 1;
            } else if i + 1 < tk_count && tk_kind[i + 1] == TK_OTHER
                      && tok_of(src, i + 1) == ":"
                      && !(i + 2 < tk_count && tk_kind[i + 2] == TK_OTHER
                           && tok_of(src, i + 2) == ":") {
                // A parameter or a field binds the name too. It holds
                // no length, so it hides an older array.
                bound_add(i, tk_scope[i], -1);
            } else if i + 1 < tk_count && tk_kind[i + 1] == TK_OTHER
                      && tok_of(src, i + 1) == "["
                      && !(i > 0 && tk_kind[i - 1] == TK_OTHER
                           && tok_of(src, i - 1) == ".") {
                // An index use. A name after a dot is a field of
                // another value, so it is no use of a name.
                var k = i + 2;
                var neg = false;
                if k < tk_count && tk_kind[k] == TK_OTHER
                   && tok_of(src, k) == "-" {
                    neg = true;
                    k = k + 1;
                }
                if k < tk_count && tk_kind[k] == TK_NUMBER
                   && k + 1 < tk_count && tk_kind[k + 1] == TK_OTHER
                   && tok_of(src, k + 1) == "]" {
                    bound_check(src, i, k, neg, idx, file_idx, out);
                }
            }
        }
        i = i + 1;
    }
}
