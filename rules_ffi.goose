// C-shim and FFI boundary audit rule GS008: flags unsafe C symbol
// bindings in Goose `extern fn` declarations and banned unsafe C calls
// or dead-store-prone `memset` secret wipes in C/header files.
namespace sast;

// is_unsafe_ffi_sym reports whether sym names a banned unsafe C symbol
// bound from Goose via `extern fn`.
fn is_unsafe_ffi_sym(sym: const u8[:]) -> bool {
    return sym == "strcpy" || sym == "strcat" || sym == "sprintf"
        || sym == "vsprintf" || sym == "gets" || sym == "atoi"
        || sym == "atol" || sym == "system" || sym == "popen"
        || sym == "tmpnam" || sym == "mktemp";
}

// is_unsafe_c_call reports whether name is a banned unsafe C call in
// C/header source.
fn is_unsafe_c_call(name: const u8[:]) -> bool {
    return name == "strcpy" || name == "strcat" || name == "sprintf"
        || name == "vsprintf" || name == "gets" || name == "tmpnam"
        || name == "mktemp" || name == "atoi" || name == "atol";
}

// is_c_secret_ident reports whether a C identifier carries a secret word
// whose wipe with plain `memset` may be eliminated by the compiler.
fn is_c_secret_ident(ident: const u8[:]) -> bool {
    var low: u8[>..] = [];
    lower_of(ident, low);
    let s = low[..];
    return has_word(s, "key") || has_word(s, "secret")
        || has_word(s, "priv") || has_word(s, "nonce")
        || has_word(s, "seed") || has_word(s, "pass")
        || has_word(s, "digest") || has_word(s, "tag")
        || has_word(s, "mac") || has_word(s, "token");
}

// ffi_str_body strips the outer quotes of a TK_STRING token.
fn ffi_str_body(lit: const u8[:]) -> const u8[:] {
    if lit.len < 2 { return ""; }
    return lit[1..lit.len - 1];
}

// ffi_find_postfix_sym scans an `extern fn` declaration starting at
// start (after `fn <name>`) up to ';' for a postfix `= "c_symbol"`
// binding. Returns the string token index, or -1 if none.
fn ffi_find_postfix_sym(src: const u8[:], start: i64) -> i64 {
    var k = start;
    var pdepth: i64 = 0;
    var bdepth: i64 = 0;
    while k < tk_count && k - start <= 256 {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "(" { pdepth = pdepth + 1; }
            else if t == ")" { if pdepth > 0 { pdepth = pdepth - 1; } }
            else if t == "[" { bdepth = bdepth + 1; }
            else if t == "]" { if bdepth > 0 { bdepth = bdepth - 1; } }
            else if pdepth == 0 && bdepth == 0 {
                if t == ";" || t == "{" || t == "}" { return -1; }
                if is_assign_eq(src, k) && k + 1 < tk_count
                    && tk_kind[k + 1] == TK_STRING {
                    return k + 1;
                }
            }
        }
        k = k + 1;
    }
    return -1;
}

// rule_ffi_goose runs GS008 on Goose source: inspects `extern fn`
// declarations (direct `extern fn strcpy(...)`, postfix `= "strcpy"`,
// and prefix `extern "strcpy" fn ...` / `extern "C" fn strcpy(...)`)
// and flags unsafe C symbol bindings.
fn rule_ffi_goose(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs008 = reg_must("GS008");
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && tok_of(src, i) == "extern" {
            var flagged = false;
            var fn_at: i64 = -1;
            if i + 1 < tk_count && tk_kind[i + 1] == TK_STRING {
                let prefix_sym = ffi_str_body(tok_of(src, i + 1));
                if is_unsafe_ffi_sym(prefix_sym) {
                    rep(out, gs008, file_idx, tk_line[i],
                        tok_col_of(src, tk_start[i]));
                    flagged = true;
                }
                if i + 2 < tk_count && tk_kind[i + 2] == TK_IDENT
                    && tok_of(src, i + 2) == "fn" {
                    fn_at = i + 2;
                }
            } else if i + 1 < tk_count && tk_kind[i + 1] == TK_IDENT
                && tok_of(src, i + 1) == "fn" {
                fn_at = i + 1;
            }
            if !flagged && fn_at >= 0 && fn_at + 1 < tk_count
                && tk_kind[fn_at + 1] == TK_IDENT {
                let fn_name = tok_of(src, fn_at + 1);
                let sym_tok = ffi_find_postfix_sym(src, fn_at + 2);
                if sym_tok >= 0 {
                    if is_unsafe_ffi_sym(ffi_str_body(tok_of(src, sym_tok))) {
                        rep(out, gs008, file_idx, tk_line[i],
                            tok_col_of(src, tk_start[i]));
                    }
                } else if is_unsafe_ffi_sym(fn_name) {
                    rep(out, gs008, file_idx, tk_line[i],
                        tok_col_of(src, tk_start[i]));
                }
            }
        }
        i = i + 1;
    }
}

// c_ident_start reports whether b can begin a C identifier.
fn c_ident_start(b: u8) -> bool {
    return (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || b == 95;
}

// c_is_member_access reports whether the identifier starting at start
// is preceded by '.' or '->' (ignoring horizontal whitespace).
fn c_is_member_access(src: const u8[:], start: i64) -> bool {
    var k = start - 1;
    while k >= 0 && (src[k] == 32 || src[k] == 9) { k = k - 1; }
    if k < 0 { return false; }
    if src[k] == 46 { return true; }
    if src[k] == 62 && k > 0 && src[k - 1] == 45 { return true; }
    return false;
}

// c_skip_comment_or_str skips a C comment (`//` or `/* ... */`) or
// string/char literal starting at pos, updating line and returning the
// new byte offset. Returns -1 when src[pos] does not start one.
fn c_skip_comment_or_str(src: const u8[:], pos: i64, line: i64&) -> i64 {
    if pos >= src.len { return -1; }
    let b = src[pos];
    if b == 47 && pos + 1 < src.len && src[pos + 1] == 47 {
        var i = pos + 2;
        while i < src.len && src[i] != 10 { i = i + 1; }
        return i;
    }
    if b == 47 && pos + 1 < src.len && src[pos + 1] == 42 {
        var i = pos + 2;
        while i < src.len {
            if src[i] == 42 && i + 1 < src.len && src[i + 1] == 47 {
                return i + 2;
            }
            if src[i] == 10 { line = line + 1; }
            i = i + 1;
        }
        return i;
    }
    if b == 34 || b == 39 {
        let q = b;
        var i = pos + 1;
        while i < src.len {
            if src[i] == 92 {
                if i + 1 < src.len {
                    if src[i + 1] == 10 { line = line + 1; }
                    i = i + 2;
                } else {
                    i = i + 1;
                }
            } else if src[i] == q {
                return i + 1;
            } else {
                if src[i] == 10 { line = line + 1; }
                i = i + 1;
            }
        }
        return i;
    }
    return -1;
}

// c_peek_lparen skips whitespace and comments after an identifier and
// returns the byte offset of '(' if one immediately follows, else -1.
fn c_peek_lparen(src: const u8[:], pos: i64) -> i64 {
    var i = pos;
    var dummy_line: i64 = 1;
    while i < src.len {
        let b = src[i];
        if b == 32 || b == 9 || b == 13 || b == 10 {
            i = i + 1;
        } else if b == 47 && i + 1 < src.len
            && (src[i + 1] == 47 || src[i + 1] == 42) {
            i = c_skip_comment_or_str(src, i, dummy_line);
        } else if b == 40 {
            return i;
        } else {
            return -1;
        }
    }
    return -1;
}

// c_first_arg_has_secret reports whether the first argument of a C call
// (starting immediately after '(' at arg_start) contains a top-level
// identifier (outside array index brackets) carrying a secret word.
fn c_first_arg_has_secret(src: const u8[:], arg_start: i64) -> bool {
    var i = arg_start;
    var pdepth: i64 = 0;
    var bdepth: i64 = 0;
    var dummy_line: i64 = 1;
    while i < src.len {
        let skipped = c_skip_comment_or_str(src, i, dummy_line);
        if skipped >= 0 {
            i = skipped;
            continue;
        }
        let b = src[i];
        if pdepth == 0 && bdepth == 0 && (b == 44 || b == 41 || b == 59) {
            return false;
        }
        if b == 40 { pdepth = pdepth + 1; i = i + 1; }
        else if b == 41 { if pdepth > 0 { pdepth = pdepth - 1; } i = i + 1; }
        else if b == 91 { bdepth = bdepth + 1; i = i + 1; }
        else if b == 93 { if bdepth > 0 { bdepth = bdepth - 1; } i = i + 1; }
        else if c_ident_start(b) {
            let start = i;
            i = i + 1;
            while i < src.len && is_ident_byte(src[i]) { i = i + 1; }
            if bdepth == 0 && is_c_secret_ident(src[start..i]) {
                return true;
            }
        } else {
            i = i + 1;
        }
    }
    return false;
}

// rule_ffi_c runs GS008 on C and header source (`.c`/`.h`), skipping
// `//` comments, `/* ... */` comments, and string/character literals.
// Flags banned unsafe C calls (`strcpy`, `strcat`, `sprintf`,
// `vsprintf`, `gets`, `tmpnam`, `mktemp`, `atoi`, `atol`) and `memset`
// calls whose first argument identifier carries a secret word.
fn rule_ffi_c(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs008 = reg_must("GS008");
    var i: i64 = 0;
    var line: i64 = 1;
    while i < src.len {
        let skipped = c_skip_comment_or_str(src, i, line);
        if skipped >= 0 {
            i = skipped;
            continue;
        }
        let b = src[i];
        if b == 10 {
            line = line + 1;
            i = i + 1;
        } else if c_ident_start(b) {
            let start = i;
            let start_line = line;
            i = i + 1;
            while i < src.len && is_ident_byte(src[i]) { i = i + 1; }
            let ident = src[start..i];
            if !c_is_member_access(src, start) {
                if is_unsafe_c_call(ident) {
                    if c_peek_lparen(src, i) >= 0 {
                        rep(out, gs008, file_idx, start_line,
                            tok_col_of(src, start));
                    }
                } else if ident == "memset" {
                    let lparen = c_peek_lparen(src, i);
                    if lparen >= 0 && c_first_arg_has_secret(src, lparen + 1) {
                        rep(out, gs008, file_idx, start_line,
                            tok_col_of(src, start));
                    }
                }
            }
        } else {
            i = i + 1;
        }
    }
}
