// The Goose-native security rules (GS001..GS007): constant-time
// comparison, secret wipe hygiene, silent buffer drops, unbounded
// data-stack growth, transactional out-buffer hygiene, structured
// boundary bypasses, and hardcoded PRNG seeds in security generators.
namespace sast;

// gs_next gives the first non-comment token index at or after i, or
// tk_count when none remains.
fn gs_next(i: i64) -> i64 {
    var k = i;
    while k < tk_count && tk_kind[k] == TK_COMMENT { k = k + 1; }
    return k;
}

// gs_prev gives the last non-comment token index at or before i, or
// -1 when none precedes it.
fn gs_prev(i: i64) -> i64 {
    var k = i;
    while k >= 0 && tk_kind[k] == TK_COMMENT { k = k - 1; }
    return k;
}

// gs_is_other reports whether token k is TK_OTHER with text ch.
fn gs_is_other(src: const u8[:], k: i64, ch: const u8[:]) -> bool {
    return k >= 0 && k < tk_count && tk_kind[k] == TK_OTHER
        && tok_of(src, k) == ch;
}

// gs_is_ident reports whether token k is TK_IDENT with text w.
fn gs_is_ident(src: const u8[:], k: i64, w: const u8[:]) -> bool {
    return k >= 0 && k < tk_count && tk_kind[k] == TK_IDENT
        && tok_of(src, k) == w;
}

// gs_is_pair reports whether tokens k and k + 1 are contiguous
// TK_OTHER tokens with texts a and b (such as ==, !=, ::, &&, ||).
fn gs_is_pair(src: const u8[:], k: i64, a: const u8[:], b: const u8[:]) -> bool {
    if k < 0 || k + 1 >= tk_count { return false; }
    if tk_kind[k] != TK_OTHER || tk_kind[k + 1] != TK_OTHER { return false; }
    if tk_end[k] != tk_start[k + 1] { return false; }
    return tok_of(src, k) == a && tok_of(src, k + 1) == b;
}

// gs_starts_with reports whether s begins with prefix.
fn gs_starts_with(s: const u8[:], prefix: const u8[:]) -> bool {
    if s.len < prefix.len { return false; }
    return s[0..prefix.len] == prefix;
}

// gs_is_all_caps reports whether s looks like an ALL_CAPS constant.
fn gs_is_all_caps(s: const u8[:]) -> bool {
    if s.len < 2 { return false; }
    var has_upper = false;
    for b in s {
        if b >= 97 && b <= 122 { return false; }
        if b >= 65 && b <= 90 { has_upper = true; }
    }
    return has_upper;
}

// gs_has_suffix_word reports whether identifier orig (lowercased into
// low) equals suf or ends with suf on a snake_case or camelCase
// boundary. Plain concatenations such as "etag" do not match "tag".
fn gs_has_suffix_word(orig: const u8[:], low: const u8[:], suf: const u8[:]) -> bool {
    if low == suf { return true; }
    if low.len <= suf.len || !ends_with(low, suf) { return false; }
    let pos = orig.len - suf.len;
    let pre = orig[pos - 1];
    if pre == 95 { return true; }
    let first = orig[pos];
    return first >= 65 && first <= 90 && pre >= 97 && pre <= 122;
}

// gs_match_close finds the matching close_ch for open_ch at open_k,
// or -1 when unbalanced.
fn gs_match_close(src: const u8[:], open_k: i64, open_ch: const u8[:],
                  close_ch: const u8[:]) -> i64 {
    if !gs_is_other(src, open_k, open_ch) { return -1; }
    var depth: i64 = 0;
    var k = open_k;
    while k < tk_count {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == open_ch { depth = depth + 1; }
            else if t == close_ch {
                depth = depth - 1;
                if depth == 0 { return k; }
            }
        }
        k = k + 1;
    }
    return -1;
}

// gs_match_open_back finds the matching open_ch for close_ch at
// close_k walking backward, or -1 when unbalanced.
fn gs_match_open_back(src: const u8[:], close_k: i64, open_ch: const u8[:],
                      close_ch: const u8[:]) -> i64 {
    if !gs_is_other(src, close_k, close_ch) { return -1; }
    var depth: i64 = 0;
    var k = close_k;
    while k >= 0 {
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == close_ch { depth = depth + 1; }
            else if t == open_ch {
                depth = depth - 1;
                if depth == 0 { return k; }
            }
        }
        k = k - 1;
    }
    return -1;
}

// gs_find_fn_body locates the name, parameter list, and body braces of
// a function definition starting at the `fn` token fn_k (including
// Goose UFCS definitions `fn ::name(...)`). Returns -1s for extern
// declarations or function types.
fn gs_find_fn_body(src: const u8[:], fn_k: i64) -> i64, i64, i64, i64 {
    let prev = gs_prev(fn_k - 1);
    if gs_is_ident(src, prev, "extern") { return -1, -1, -1, -1; }
    var name_k = gs_next(fn_k + 1);
    if gs_is_pair(src, name_k, ":", ":") {
        name_k = gs_next(name_k + 2);
    }
    if name_k >= tk_count || tk_kind[name_k] != TK_IDENT {
        return -1, -1, -1, -1;
    }
    var k = gs_next(name_k + 1);
    // Skip optional generic parameter list <...>.
    if gs_is_other(src, k, "<") {
        let gt = gs_match_close(src, k, "<", ">");
        if gt < 0 { return -1, -1, -1, -1; }
        k = gs_next(gt + 1);
    }
    if !gs_is_other(src, k, "(") { return -1, -1, -1, -1; }
    let params_open = k;
    let params_close = gs_match_close(src, params_open, "(", ")");
    if params_close < 0 { return -1, -1, -1, -1; }
    // Scan past optional return type to the opening brace of the body.
    k = gs_next(params_close + 1);
    var pdepth: i64 = 0;
    var bdepth: i64 = 0;
    var adepth: i64 = 0;
    while k < tk_count {
        if tk_kind[k] == TK_COMMENT { k = k + 1; continue; }
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "(" { pdepth = pdepth + 1; }
            else if t == ")" && pdepth > 0 { pdepth = pdepth - 1; }
            else if t == "[" { bdepth = bdepth + 1; }
            else if t == "]" && bdepth > 0 { bdepth = bdepth - 1; }
            else if t == "<" { adepth = adepth + 1; }
            else if t == ">" && adepth > 0 { adepth = adepth - 1; }
            else if pdepth == 0 && bdepth == 0 && adepth == 0 {
                if t == "{" {
                    let body_close = gs_match_close(src, k, "{", "}");
                    if body_close < 0 { return -1, -1, -1, -1; }
                    return name_k, params_open, k, body_close;
                }
                if t == ";" || t == "}" { return -1, -1, -1, -1; }
            }
        } else if pdepth == 0 && bdepth == 0 && adepth == 0
            && tk_kind[k] == TK_IDENT {
            let w = tok_of(src, k);
            if w == "fn" || w == "struct" || w == "enum" {
                return -1, -1, -1, -1;
            }
        }
        k = k + 1;
    }
    return -1, -1, -1, -1;
}

// =====================================================================
// GS001: Constant-time comparison
// =====================================================================

// gs_is_scalar_type_at reports whether the type starting at ty_k is a
// plain scalar integer or bool (not a slice or array like u8[:] or u8[16]).
fn gs_is_scalar_type_at(src: const u8[:], ty_k: i64) -> bool {
    var k = gs_next(ty_k);
    if gs_is_ident(src, k, "const") { k = gs_next(k + 1); }
    if k >= tk_count || tk_kind[k] != TK_IDENT { return false; }
    let w = tok_of(src, k);
    let is_prim = w == "u8" || w == "i8" || w == "u16" || w == "i16"
        || w == "u32" || w == "i32" || w == "u64" || w == "i64"
        || w == "bool";
    if !is_prim { return false; }
    let nxt = gs_next(k + 1);
    return !gs_is_other(src, nxt, "[");
}

// gs_is_scalar_init_at reports whether the initializer starting at
// rhs_k clearly produces a scalar integer (numeric literal or fixed-
// width endian reader like read_le_u64 / read_be_u32).
fn gs_is_scalar_init_at(src: const u8[:], rhs_k: i64) -> bool {
    var k = gs_next(rhs_k);
    if k >= tk_count { return false; }
    if tk_kind[k] == TK_NUMBER { return true; }
    // Skip optional module:: prefix.
    while k < tk_count && tk_kind[k] == TK_IDENT
        && gs_is_pair(src, k + 1, ":", ":") {
        k = gs_next(k + 3);
    }
    if k >= tk_count || tk_kind[k] != TK_IDENT { return false; }
    let w = tok_of(src, k);
    return (gs_starts_with(w, "read_le_u") || gs_starts_with(w, "read_be_u")
        || gs_starts_with(w, "read_le_i") || gs_starts_with(w, "read_be_i"))
        && gs_is_other(src, gs_next(k + 1), "(");
}

// gs_var_is_scalar reports whether name is declared with a scalar type
// or scalar integer initializer within [range_start..range_end), or as
// a scalar struct field when is_field is true.
fn gs_var_is_scalar(src: const u8[:], name: const u8[:], range_start: i64,
                    range_end: i64, is_field: bool) -> bool {
    var k = range_start;
    while k < range_end {
        if tk_kind[k] == TK_IDENT && tok_of(src, k) == name {
            let c = gs_next(k + 1);
            if is_single_colon(src, c) && gs_is_scalar_type_at(src, c + 1) {
                return true;
            }
            if is_assign_eq(src, c) && gs_is_scalar_init_at(src, c + 1) {
                let decl = gs_prev(k - 1);
                if gs_is_ident(src, decl, "let") || gs_is_ident(src, decl, "var") {
                    return true;
                }
            }
        }
        k = k + 1;
    }
    if !is_field { return false; }
    // For `.field` accesses, check struct definitions in the same file.
    var s: i64 = 0;
    while s < tk_count {
        if gs_is_ident(src, s, "struct") {
            let nk = gs_next(s + 1);
            if nk < tk_count && tk_kind[nk] == TK_IDENT {
                var o = gs_next(nk + 1);
                if gs_is_other(src, o, "<") {
                    let gt = gs_match_close(src, o, "<", ">");
                    if gt >= 0 { o = gs_next(gt + 1); }
                }
                if gs_is_other(src, o, "{") {
                    let cl = gs_match_close(src, o, "{", "}");
                    if cl > o {
                        var f = o + 1;
                        while f < cl {
                            if tk_kind[f] == TK_IDENT && tok_of(src, f) == name {
                                let c = gs_next(f + 1);
                                if is_single_colon(src, c)
                                    && gs_is_scalar_type_at(src, c + 1) {
                                    return true;
                                }
                            }
                            f = f + 1;
                        }
                        s = cl;
                    }
                }
            }
        }
        s = s + 1;
    }
    return false;
}

// gs_is_noncrypto_sys_tag reports whether a lowercased `*_tag` name is
// a non-cryptographic systems identifier (thread/session/poller/ASN.1 tag).
fn gs_is_noncrypto_sys_tag(low: const u8[:]) -> bool {
    return low == "owner_tag" || low == "thread_tag"
        || low == "session_tag" || low == "h3_session_tag"
        || low == "cur_tag" || low == "old_tag"
        || low == "rx_tag" || low == "tx_tag"
        || low == "listener_tag" || low == "req_tag"
        || low == "ctx_tag" || low == "cand_tag" || low == "cons_tag"
        || low == "time_tag" || low == "next_tag" || low == "seq_tag"
        || low == "base_tag" || low == "ext_tag" || low == "pc_tag"
        || low == "opt_tag" || low == "param_tag" || low == "top_tag"
        || low == "alg_tag" || low == "bs_tag" || low == "loc_tag"
        || low == "resp_id_tag" || low == "responder_id_tag"
        || low == "cert_status_tag" || low == "min_ver_tag"
        || low == "out_tag"
        || ends_with(low, "_thread_tag")
        || ends_with(low, "_session_tag")
        || ends_with(low, "_owner_tag");
}

// gs_is_ct_target_name reports whether identifier orig names a MAC,
// HMAC, authentication tag, expected signature, or token hash.
fn gs_is_ct_target_name(orig: const u8[:], low_buf: u8[>..]&) -> bool {
    if gs_is_all_caps(orig) { return false; }
    low_buf.resize(0, 0);
    lower_of(orig, low_buf);
    let low = low_buf[..];
    if gs_has_suffix_word(orig, low, "mac")
        || gs_has_suffix_word(orig, low, "hmac")
        || gs_has_suffix_word(orig, low, "auth_tag")
        || gs_has_suffix_word(orig, low, "expected_mac")
        || gs_has_suffix_word(orig, low, "expected_tag")
        || gs_has_suffix_word(orig, low, "computed_tag")
        || gs_has_suffix_word(orig, low, "expected_sig")
        || gs_has_suffix_word(orig, low, "token_hash") {
        return true;
    }
    if gs_has_suffix_word(orig, low, "tag") {
        return !gs_is_noncrypto_sys_tag(low);
    }
    return false;
}

// gs_is_enum_variant reports whether token k is an enum variant like
// `Alert.BadRecordMac` (identifier starting with uppercase after `.`).
fn gs_is_enum_variant(src: const u8[:], k: i64) -> bool {
    if k < 0 || k >= tk_count || tk_kind[k] != TK_IDENT { return false; }
    let w = tok_of(src, k);
    if w.len == 0 || w[0] < 65 || w[0] > 90 { return false; }
    return gs_is_other(src, gs_prev(k - 1), ".");
}

// gs_is_trivial_operand reports whether operand token k (number, bool,
// null, empty/1-byte string, .len/.cap, enum variant, or ALL_CAPS
// constant) makes an == / != comparison non-secret.
fn gs_is_trivial_operand(src: const u8[:], k: i64) -> bool {
    if k < 0 || k >= tk_count { return false; }
    if tk_kind[k] == TK_NUMBER { return true; }
    if tk_kind[k] == TK_STRING {
        // Empty string "" or 1-byte sentinel like "*" or 'a'.
        return tok_of(src, k).len <= 3;
    }
    if tk_kind[k] == TK_IDENT {
        let w = tok_of(src, k);
        if w == "true" || w == "false" || w == "null" { return true; }
        if (w == "len" || w == "cap") && gs_is_other(src, gs_prev(k - 1), ".") {
            return true;
        }
        if gs_is_enum_variant(src, k) { return true; }
        if gs_is_all_caps(w) { return true; }
    }
    return false;
}

// gs_extract_lhs returns the terminal operand token index on the left
// of an == or != operator at op_k, skipping trailing [...] suffixes.
fn gs_extract_lhs(src: const u8[:], op_k: i64) -> i64 {
    var k = gs_prev(op_k - 1);
    while k >= 0 && gs_is_other(src, k, "]") {
        let open = gs_match_open_back(src, k, "[", "]");
        if open < 0 { return -1; }
        k = gs_prev(open - 1);
    }
    return k;
}

// gs_extract_rhs returns the terminal operand token index on the right
// of an == or != operator at op_k, walking `a::b.c[...]` chains.
fn gs_extract_rhs(src: const u8[:], op_k: i64) -> i64 {
    var k = gs_next(op_k + 2);
    if k >= tk_count { return -1; }
    // Handle unary minus on a numeric literal: `== -1`.
    if gs_is_other(src, k, "-") {
        let n = gs_next(k + 1);
        if n < tk_count && tk_kind[n] == TK_NUMBER { return n; }
    }
    if tk_kind[k] != TK_IDENT { return k; }
    var last_id = k;
    var cur = gs_next(k + 1);
    while cur < tk_count {
        if gs_is_other(src, cur, ".") {
            let nxt = gs_next(cur + 1);
            if nxt < tk_count && tk_kind[nxt] == TK_IDENT {
                last_id = nxt;
                cur = gs_next(nxt + 1);
                continue;
            }
            break;
        } else if gs_is_pair(src, cur, ":", ":") {
            let nxt = gs_next(cur + 2);
            if nxt < tk_count && tk_kind[nxt] == TK_IDENT {
                last_id = nxt;
                cur = gs_next(nxt + 1);
                continue;
            }
            break;
        } else if gs_is_other(src, cur, "[") {
            let cl = gs_match_close(src, cur, "[", "]");
            if cl < 0 { break; }
            cur = gs_next(cl + 1);
            continue;
        }
        break;
    }
    return last_id;
}

// gs_check_ct_eq_range scans [start_k..end_k) for == / != comparisons
// on secret MAC/tag identifiers, using [scope_start..scope_end) to
// recognize scalar-typed non-crypto tags (such as ASN.1 u8 or poller u64).
fn gs_check_ct_eq_range(src: const u8[:], start_k: i64, end_k: i64,
                        scope_start: i64, scope_end: i64,
                        gs001: i64, file_idx: i64, out: Finding[>..]&,
                        low_buf: u8[>..]&) {
    var i = start_k;
    while i < end_k {
        let is_eq = gs_is_pair(src, i, "=", "=");
        let is_ne = gs_is_pair(src, i, "!", "=");
        if is_eq || is_ne {
            // Skip Goose reference identity operators `.==` and `.!=`,
            // and guard against `===` or `==>`.
            let has_dot = i > 0 && gs_is_other(src, i - 1, ".")
                && tk_end[i - 1] == tk_start[i];
            let has_pre = i > 0 && tk_kind[i - 1] == TK_OTHER
                && tk_end[i - 1] == tk_start[i]
                && (tok_of(src, i - 1) == "=" || tok_of(src, i - 1) == "!"
                    || tok_of(src, i - 1) == "<" || tok_of(src, i - 1) == ">");
            let has_post = i + 2 < tk_count && tk_kind[i + 2] == TK_OTHER
                && tk_start[i + 2] == tk_end[i + 1]
                && (tok_of(src, i + 2) == "=" || tok_of(src, i + 2) == ">");
            if !has_dot && !has_pre && !has_post {
                let lk = gs_extract_lhs(src, i);
                let rk = gs_extract_rhs(src, i);
                if !gs_is_trivial_operand(src, lk)
                    && !gs_is_trivial_operand(src, rk) {
                    let l_hit = lk >= 0 && tk_kind[lk] == TK_IDENT
                        && gs_is_ct_target_name(tok_of(src, lk), low_buf);
                    let r_hit = rk >= 0 && tk_kind[rk] == TK_IDENT
                        && gs_is_ct_target_name(tok_of(src, rk), low_buf);
                    if l_hit || r_hit {
                        var scalar = false;
                        if lk >= 0 && tk_kind[lk] == TK_IDENT {
                            let l_field = gs_is_other(src, gs_prev(lk - 1), ".");
                            if gs_var_is_scalar(src, tok_of(src, lk),
                                                scope_start, scope_end, l_field) {
                                scalar = true;
                            }
                        }
                        if !scalar && rk >= 0 && tk_kind[rk] == TK_IDENT {
                            let r_field = gs_is_other(src, gs_prev(rk - 1), ".");
                            if gs_var_is_scalar(src, tok_of(src, rk),
                                                scope_start, scope_end, r_field) {
                                scalar = true;
                            }
                        }
                        if !scalar {
                            rep(out, gs001, file_idx, tk_line[i],
                                tok_col_of(src, tk_start[i]));
                        }
                    }
                }
            }
            i = i + 2;
            continue;
        }
        i = i + 1;
    }
}

// gs_rule_ct_cmp runs GS001: non-constant-time == / != on MAC/tag
// identifiers and calls to goose_core::ct_eq_bytes.
fn gs_rule_ct_cmp(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs001 = reg_must("GS001");
    var low_buf: u8[>..] = [];
    // Pass 1: flag calls to goose_core::ct_eq_bytes.
    var i: i64 = 0;
    while i < tk_count {
        if gs_is_ident(src, i, "goose_core")
            && gs_is_pair(src, i + 1, ":", ":")
            && gs_is_ident(src, i + 3, "ct_eq_bytes")
            && gs_is_other(src, gs_next(i + 4), "(") {
            rep(out, gs001, file_idx, tk_line[i], tok_col_of(src, tk_start[i]));
        }
        i = i + 1;
    }
    // Pass 2: check == / != per function (so scalar params/locals scope
    // accurately) and also any top-level code outside functions.
    i = 0;
    var last_end: i64 = 0;
    while i < tk_count {
        if gs_is_ident(src, i, "fn") {
            let name_k, params_open, body_open, body_close =
                gs_find_fn_body(src, i);
            if body_open >= 0 {
                if i > last_end {
                    gs_check_ct_eq_range(src, last_end, i, last_end, i,
                                         gs001, file_idx, out, low_buf);
                }
                let _ = name_k;
                gs_check_ct_eq_range(src, body_open + 1, body_close,
                                     params_open, body_close,
                                     gs001, file_idx, out, low_buf);
                last_end = body_close + 1;
                i = body_close + 1;
                continue;
            }
        }
        i = i + 1;
    }
    if last_end < tk_count {
        gs_check_ct_eq_range(src, last_end, tk_count, last_end, tk_count,
                             gs001, file_idx, out, low_buf);
    }
}

// =====================================================================
// GS002: Secret wipe hygiene (strict tier)
// =====================================================================

// gs_is_secret_buf_name reports whether a declared identifier names a
// secret key or PEM buffer that should be zeroized before returning.
fn gs_is_secret_buf_name(orig: const u8[:], low_buf: u8[>..]&) -> bool {
    low_buf.resize(0, 0);
    lower_of(orig, low_buf);
    let low = low_buf[..];
    return gs_has_suffix_word(orig, low, "secret_key")
        || gs_has_suffix_word(orig, low, "priv_key")
        || gs_has_suffix_word(orig, low, "private_key")
        || gs_has_suffix_word(orig, low, "shared_secret")
        || gs_has_suffix_word(orig, low, "session_key")
        || gs_has_suffix_word(orig, low, "master_key")
        || gs_has_suffix_word(orig, low, "aes_key")
        || gs_has_suffix_word(orig, low, "chacha_key")
        || gs_has_suffix_word(orig, low, "hmac_key")
        || gs_has_suffix_word(orig, low, "raw_pem");
}

// gs_is_wipe_ident reports whether identifier w is a zeroize or stack
// scrub call.
fn gs_is_wipe_ident(w: const u8[:]) -> bool {
    return gs_starts_with(w, "secure_zeroize")
        || w == "secure_scrub_stack"
        || w == "ct_zeroize"
        || w == "ct_scrub_stack"
        || gs_starts_with(w, "aes_zeroize")
        || gs_starts_with(w, "aes_gcm_zeroize");
}

// gs_is_wipe_helper_fn reports whether the function itself implements
// zeroization, stack scrubbing, or constant-time barriers.
fn gs_is_wipe_helper_fn(name: const u8[:]) -> bool {
    return gs_starts_with(name, "secure_zeroize")
        || gs_starts_with(name, "secure_scrub")
        || gs_starts_with(name, "zeroize_")
        || gs_starts_with(name, "ct_barrier")
        || gs_starts_with(name, "ct_eq_");
}

// gs_rule_secret_wipe runs GS002: inside a fn body that declares a
// secret buffer or calls bignum::*, flag when no secure_zeroize or
// secure_scrub_stack call appears in the body.
fn gs_rule_secret_wipe(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs002 = reg_must("GS002");
    var low_buf: u8[>..] = [];
    var i: i64 = 0;
    while i < tk_count {
        if gs_is_ident(src, i, "fn") {
            let name_k, params_open, body_open, body_close =
                gs_find_fn_body(src, i);
            let _ = params_open;
            if body_open >= 0 {
                if !gs_is_wipe_helper_fn(tok_of(src, name_k)) {
                    var has_wipe = false;
                    var first_trig: i64 = -1;
                    var k = body_open + 1;
                    while k < body_close {
                        if tk_kind[k] == TK_IDENT {
                            let w = tok_of(src, k);
                            if gs_is_wipe_ident(w) {
                                has_wipe = true;
                            } else if w == "var" || w == "let" {
                                // Check one or more comma-separated bound names.
                                var v = gs_next(k + 1);
                                while v < body_close && tk_kind[v] == TK_IDENT {
                                    if first_trig < 0
                                        && gs_is_secret_buf_name(tok_of(src, v),
                                                                 low_buf) {
                                        first_trig = v;
                                    }
                                    let sep = gs_next(v + 1);
                                    if gs_is_other(src, sep, ",") {
                                        v = gs_next(sep + 1);
                                    } else {
                                        break;
                                    }
                                }
                            } else if w == "bignum"
                                && gs_is_pair(src, k + 1, ":", ":")
                                && k + 3 < body_close
                                && tk_kind[k + 3] == TK_IDENT
                                && gs_is_other(src, gs_next(k + 4), "(") {
                                let callee = tok_of(src, k + 3);
                                if !gs_is_wipe_ident(callee)
                                    && !gs_starts_with(callee, "ct_barrier")
                                    && first_trig < 0 {
                                    first_trig = k;
                                }
                            }
                        }
                        k = k + 1;
                    }
                    if first_trig >= 0 && !has_wipe {
                        rep(out, gs002, file_idx, tk_line[first_trig],
                            tok_col_of(src, tk_start[first_trig]));
                    }
                }
                i = body_close + 1;
                continue;
            }
        }
        i = i + 1;
    }
}

// =====================================================================
// GS003: Silent buffer drop
// =====================================================================

// gs_expr_base_back walks backward from the token before `.len` over
// an lvalue expression `a.b[i].c` and returns its first token index.
fn gs_expr_base_back(src: const u8[:], end_k: i64) -> i64 {
    var k = gs_prev(end_k);
    if k < 0 { return -1; }
    while k >= 0 {
        if gs_is_other(src, k, "]") {
            let open = gs_match_open_back(src, k, "[", "]");
            if open < 0 { return -1; }
            k = gs_prev(open - 1);
            continue;
        }
        if tk_kind[k] != TK_IDENT { return -1; }
        let p = gs_prev(k - 1);
        if gs_is_other(src, p, ".") {
            k = gs_prev(p - 1);
            continue;
        }
        return k;
    }
    return -1;
}

// gs_same_tokens reports whether non-comment tokens in [a1..a2] equal
// those in [b1..b2] one by one.
fn gs_same_tokens(src: const u8[:], a1: i64, a2: i64, b1: i64, b2: i64) -> bool {
    var p = gs_next(a1);
    var q = gs_next(b1);
    while p <= a2 && q <= b2 {
        if tk_kind[p] != tk_kind[q] || tok_of(src, p) != tok_of(src, q) {
            return false;
        }
        p = gs_next(p + 1);
        q = gs_next(q + 1);
    }
    return p > a2 && q > b2;
}

// gs_cond_has_len_lt_cap reports whether tokens in [cond_start..cond_end)
// contain `<x>.len < <x>.cap` on the same buffer expression `<x>`.
fn gs_cond_has_len_lt_cap(src: const u8[:], cond_start: i64,
                          cond_end: i64) -> bool {
    var k = cond_start;
    while k < cond_end {
        if gs_is_other(src, k, "<")
            && !gs_is_pair(src, k, "<", "=")
            && !gs_is_pair(src, k, "<", "<")
            && !(k > 0 && gs_is_pair(src, k - 1, "<", "<")) {
            let len_k = gs_prev(k - 1);
            let dot_l = gs_prev(len_k - 1);
            if gs_is_ident(src, len_k, "len") && gs_is_other(src, dot_l, ".") {
                let l_end = gs_prev(dot_l - 1);
                let l_start = gs_expr_base_back(src, l_end);
                if l_start >= cond_start && l_start <= l_end {
                    // Walk forward from k + 1 over `<x>.cap`.
                    let r_start = gs_next(k + 1);
                    var cur = r_start;
                    var last_dot: i64 = -1;
                    var cap_k: i64 = -1;
                    while cur < cond_end {
                        if tk_kind[cur] == TK_IDENT {
                            let nxt = gs_next(cur + 1);
                            if gs_is_other(src, nxt, ".") {
                                last_dot = nxt;
                                cur = gs_next(nxt + 1);
                                continue;
                            }
                            if gs_is_other(src, nxt, "[") {
                                let cl = gs_match_close(src, nxt, "[", "]");
                                if cl < 0 || cl >= cond_end { break; }
                                let after_b = gs_next(cl + 1);
                                if gs_is_other(src, after_b, ".") {
                                    last_dot = after_b;
                                    cur = gs_next(after_b + 1);
                                    continue;
                                }
                                break;
                            }
                            if last_dot >= 0 && tok_of(src, cur) == "cap" {
                                cap_k = cur;
                            }
                            break;
                        }
                        break;
                    }
                    if cap_k >= 0 && last_dot > r_start {
                        let r_end = gs_prev(last_dot - 1);
                        if gs_same_tokens(src, l_start, l_end, r_start, r_end) {
                            return true;
                        }
                    }
                }
            }
        }
        k = k + 1;
    }
    return false;
}

// gs_block_ends_with_return reports whether the last top-level
// statement inside { open_b .. close_b } begins with `return`.
fn gs_block_ends_with_return(src: const u8[:], open_b: i64, close_b: i64) -> bool {
    var depth: i64 = 0;
    var stmt_start: i64 = -1;
    var expect_stmt = true;
    var k = open_b + 1;
    while k < close_b {
        if tk_kind[k] == TK_COMMENT { k = k + 1; continue; }
        if depth == 0 && expect_stmt {
            stmt_start = k;
            expect_stmt = false;
        }
        if tk_kind[k] == TK_OTHER {
            let t = tok_of(src, k);
            if t == "{" { depth = depth + 1; }
            else if t == "}" {
                if depth > 0 { depth = depth - 1; }
                if depth == 0 { expect_stmt = true; }
            } else if t == ";" && depth == 0 {
                expect_stmt = true;
            }
        }
        k = k + 1;
    }
    return stmt_start >= 0 && gs_is_ident(src, stmt_start, "return");
}

// gs_is_try_mut_call reports whether name is one of the bounded
// mutation helpers whose bool return value must not be ignored.
fn gs_is_try_mut_call(name: const u8[:]) -> bool {
    return name == "try_push" || name == "try_append" || name == "try_set";
}

// gs_call_chain_start walks backward from a call identifier at call_k
// across receiver chains (`a.b[i].try_push`) and module qualifiers
// (`core::try_push`) to return the first token of the call expression.
fn gs_call_chain_start(src: const u8[:], call_k: i64) -> i64 {
    var head = call_k;
    while head > 0 {
        let p = gs_prev(head - 1);
        if gs_is_other(src, p, ".") {
            var obj = gs_prev(p - 1);
            while obj >= 0 && (gs_is_other(src, obj, "]")
                               || gs_is_other(src, obj, ")")) {
                let open = if tok_of(src, obj) == "]" {
                    gs_match_open_back(src, obj, "[", "]")
                } else {
                    gs_match_open_back(src, obj, "(", ")")
                };
                if open < 0 { return head; }
                obj = gs_prev(open - 1);
            }
            if obj >= 0 && tk_kind[obj] == TK_IDENT {
                head = obj;
                continue;
            }
            break;
        }
        if p > 0 && gs_is_pair(src, p - 1, ":", ":") {
            let mod_k = gs_prev(p - 2);
            if mod_k >= 0 && tk_kind[mod_k] == TK_IDENT {
                head = mod_k;
                continue;
            }
        }
        break;
    }
    return head;
}

// gs_prev_uses_bool reports whether the token immediately preceding a
// try_* call expression consumes its boolean result.
fn gs_prev_uses_bool(src: const u8[:], prev: i64) -> bool {
    if prev < 0 { return false; }
    if tk_kind[prev] == TK_OTHER {
        let ch = tok_of(src, prev);
        if ch == "=" || ch == ":" || ch == "!" || ch == "(" || ch == "," {
            return true;
        }
        if ch == "&" && prev > 0 && gs_is_pair(src, prev - 1, "&", "&") {
            return true;
        }
        if ch == "|" && prev > 0 && gs_is_pair(src, prev - 1, "|", "|") {
            return true;
        }
        if ch == ">" && prev > 0 && gs_is_pair(src, prev - 1, "=", ">") {
            return true;
        }
        return false;
    }
    if tk_kind[prev] == TK_IDENT {
        let w = tok_of(src, prev);
        return w == "if" || w == "guard" || w == "return" || w == "while"
            || w == "and" || w == "or" || w == "assert";
    }
    return false;
}

// gs_is_ufcs_fn_def reports whether token i is the name of a UFCS
// function definition `fn ::name(...)`.
fn gs_is_ufcs_fn_def(src: const u8[:], i: i64) -> bool {
    let p = gs_prev(i - 1);
    if p <= 0 || !gs_is_pair(src, p - 1, ":", ":") { return false; }
    return gs_is_ident(src, gs_prev(p - 2), "fn");
}

// gs_rule_silent_drop runs GS003: `if <x>.len < <x>.cap { ... }` with
// no `else` branch (and no early-return fallback), plus standalone
// ignored calls to try_push / try_append / try_set.
fn gs_rule_silent_drop(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs003 = reg_must("GS003");
    var i: i64 = 0;
    while i < tk_count {
        if gs_is_ident(src, i, "if") {
            // Find the opening brace of this if condition.
            var k = gs_next(i + 1);
            var pdepth: i64 = 0;
            var bdepth: i64 = 0;
            var open_b: i64 = -1;
            while k < tk_count {
                if tk_kind[k] == TK_OTHER {
                    let t = tok_of(src, k);
                    if t == "(" { pdepth = pdepth + 1; }
                    else if t == ")" && pdepth > 0 { pdepth = pdepth - 1; }
                    else if t == "[" { bdepth = bdepth + 1; }
                    else if t == "]" && bdepth > 0 { bdepth = bdepth - 1; }
                    else if pdepth == 0 && bdepth == 0 {
                        if t == "{" { open_b = k; break; }
                        if t == ";" || t == "}" { break; }
                    }
                }
                k = k + 1;
            }
            if open_b > i && gs_cond_has_len_lt_cap(src, i + 1, open_b) {
                let close_b = gs_match_close(src, open_b, "{", "}");
                if close_b > open_b {
                    let after = gs_next(close_b + 1);
                    let has_else = gs_is_ident(src, after, "else");
                    let early_ret = gs_block_ends_with_return(src, open_b, close_b)
                        && after < tk_count && !gs_is_other(src, after, "}");
                    if !has_else && !early_ret {
                        rep(out, gs003, file_idx, tk_line[i],
                            tok_col_of(src, tk_start[i]));
                    }
                }
            }
        } else if tk_kind[i] == TK_IDENT && gs_is_try_mut_call(tok_of(src, i))
            && is_call(src, i) && !gs_is_ufcs_fn_def(src, i) {
            let head = gs_call_chain_start(src, i);
            let prev = gs_prev(head - 1);
            if !gs_prev_uses_bool(src, prev) {
                let close_p = gs_match_close(src, i + 1, "(", ")");
                var is_expr_tail = false;
                if close_p > i {
                    let after = gs_next(close_p + 1);
                    if gs_is_pair(src, after, "&", "&")
                        || gs_is_pair(src, after, "|", "|")
                        || gs_is_pair(src, after, "=", "=")
                        || gs_is_pair(src, after, "!", "=")
                        || gs_is_ident(src, after, "else")
                        || gs_is_other(src, after, "}") {
                        is_expr_tail = true;
                    }
                }
                if !is_expr_tail {
                    rep(out, gs003, file_idx, tk_line[i],
                        tok_col_of(src, tk_start[i]));
                }
            }
        }
        i = i + 1;
    }
}

// =====================================================================
// GS004: Unbounded data-stack growth
// =====================================================================

// gs_is_grow_bracket reports whether token k starts `[>..` (matching
// both `[>..]` and `[>..<]`).
fn gs_is_grow_bracket(src: const u8[:], k: i64) -> bool {
    return k >= 0 && k + 3 < tk_count
        && gs_is_other(src, k, "[")
        && gs_is_other(src, k + 1, ">")
        && gs_is_other(src, k + 2, ".")
        && gs_is_other(src, k + 3, ".");
}

// gs_is_wire_struct_name reports whether struct name ends with Frame,
// Packet, or WireHeader.
fn gs_is_wire_struct_name(name: const u8[:]) -> bool {
    return ends_with(name, "Frame")
        || ends_with(name, "Packet")
        || ends_with(name, "WireHeader");
}

// gs_rule_unbounded_growth runs GS004: `var <name>: ...[>..]` inside a
// while/for loop body, and `u8[>..]` fields inside *Frame, *Packet, or
// *WireHeader structs.
fn gs_rule_unbounded_growth(src: const u8[:], file_idx: i64,
                            out: Finding[>..]&) {
    let gs004 = reg_must("GS004");
    var brace_is_loop: i64[>..] = [];
    var loop_depth: i64 = 0;
    var in_loop_hdr = false;
    var hdr_p: i64 = 0;
    var hdr_b: i64 = 0;
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_COMMENT { i = i + 1; continue; }
        if tk_kind[i] == TK_IDENT {
            let w = tok_of(src, i);
            if w == "while"
                || (w == "for" && !gs_is_ident(src, gs_prev(i - 1), "const")) {
                in_loop_hdr = true;
                hdr_p = 0;
                hdr_b = 0;
            } else if w == "var" && loop_depth > 0 {
                let name_k = gs_next(i + 1);
                let col_k = gs_next(name_k + 1);
                if name_k < tk_count && tk_kind[name_k] == TK_IDENT
                    && is_single_colon(src, col_k) {
                    var t = gs_next(col_k + 1);
                    while t < tk_count {
                        if tk_kind[t] == TK_COMMENT { t = t + 1; continue; }
                        if gs_is_grow_bracket(src, t) {
                            rep(out, gs004, file_idx, tk_line[i],
                                tok_col_of(src, tk_start[i]));
                            break;
                        }
                        if tk_kind[t] == TK_OTHER {
                            let ch = tok_of(src, t);
                            if ch == "=" || ch == ";" || ch == "{" || ch == "}" {
                                break;
                            }
                        }
                        t = t + 1;
                    }
                }
            } else if w == "struct" {
                let name_k = gs_next(i + 1);
                if name_k < tk_count && tk_kind[name_k] == TK_IDENT
                    && gs_is_wire_struct_name(tok_of(src, name_k)) {
                    var o = gs_next(name_k + 1);
                    if gs_is_other(src, o, "<") {
                        let gt = gs_match_close(src, o, "<", ">");
                        if gt >= 0 { o = gs_next(gt + 1); }
                    }
                    if gs_is_other(src, o, "{") {
                        let cl = gs_match_close(src, o, "{", "}");
                        if cl > o {
                            var f = o + 1;
                            var fd: i64 = 0;
                            while f < cl {
                                if tk_kind[f] == TK_OTHER {
                                    let ch = tok_of(src, f);
                                    if ch == "{" { fd = fd + 1; }
                                    else if ch == "}" && fd > 0 { fd = fd - 1; }
                                } else if fd == 0 && tk_kind[f] == TK_IDENT {
                                    let c = gs_next(f + 1);
                                    if is_single_colon(src, c) {
                                        var t = gs_next(c + 1);
                                        while t < cl {
                                            if gs_is_ident(src, t, "u8")
                                                && gs_is_grow_bracket(src, gs_next(t + 1)) {
                                                rep(out, gs004, file_idx, tk_line[f],
                                                    tok_col_of(src, tk_start[f]));
                                                break;
                                            }
                                            if tk_kind[t] == TK_OTHER {
                                                let ch = tok_of(src, t);
                                                if ch == "," || ch == "="
                                                    || ch == ";" || ch == "}" {
                                                    break;
                                                }
                                            }
                                            t = t + 1;
                                        }
                                    }
                                }
                                f = f + 1;
                            }
                        }
                    }
                }
            }
        } else if tk_kind[i] == TK_OTHER {
            let ch = tok_of(src, i);
            if in_loop_hdr {
                if ch == "(" { hdr_p = hdr_p + 1; }
                else if ch == ")" && hdr_p > 0 { hdr_p = hdr_p - 1; }
                else if ch == "[" { hdr_b = hdr_b + 1; }
                else if ch == "]" && hdr_b > 0 { hdr_b = hdr_b - 1; }
                else if ch == "{" && hdr_p == 0 && hdr_b == 0 {
                    brace_is_loop.push(1);
                    loop_depth = loop_depth + 1;
                    in_loop_hdr = false;
                } else if ch == ";" && hdr_p == 0 && hdr_b == 0 {
                    in_loop_hdr = false;
                }
            } else if ch == "{" {
                brace_is_loop.push(0);
            } else if ch == "}" {
                if brace_is_loop.len > 0 {
                    let top = brace_is_loop[brace_is_loop.len - 1];
                    brace_is_loop.resize(brace_is_loop.len - 1, 0);
                    if top == 1 && loop_depth > 0 {
                        loop_depth = loop_depth - 1;
                    }
                }
            }
        }
        i = i + 1;
    }
}

// =====================================================================
// GS005: Transactional out-buffer hygiene (strict tier)
// =====================================================================

// gs_scan_out_params inspects the parameter list (params_open..params_close)
// and reports whether `out` and/or `dst` are mutable `&` parameters.
fn gs_scan_out_params(src: const u8[:], params_open: i64,
                      params_close: i64) -> bool, bool {
    var has_out = false;
    var has_dst = false;
    var k = params_open + 1;
    var pd: i64 = 0;
    var bd: i64 = 0;
    var ad: i64 = 0;
    while k < params_close {
        if tk_kind[k] == TK_COMMENT { k = k + 1; continue; }
        if pd == 0 && bd == 0 && ad == 0 && tk_kind[k] == TK_IDENT {
            let pname = tok_of(src, k);
            let col_k = gs_next(k + 1);
            if (pname == "out" || pname == "dst")
                && is_single_colon(src, col_k) {
                var t = gs_next(col_k + 1);
                let is_const = gs_is_ident(src, t, "const");
                var saw_amp = false;
                var td: i64 = 0;
                while t < params_close {
                    if tk_kind[t] == TK_OTHER {
                        let ch = tok_of(src, t);
                        if ch == "(" || ch == "[" || ch == "<" { td = td + 1; }
                        else if (ch == ")" || ch == "]" || ch == ">") && td > 0 {
                            td = td - 1;
                        } else if td == 0 {
                            if ch == "&" { saw_amp = true; }
                            else if ch == "," || ch == "=" { break; }
                        }
                    }
                    t = t + 1;
                }
                if saw_amp && !is_const {
                    if pname == "out" { has_out = true; }
                    else { has_dst = true; }
                }
            }
        }
        if tk_kind[k] == TK_OTHER {
            let ch = tok_of(src, k);
            if ch == "(" { pd = pd + 1; }
            else if ch == ")" && pd > 0 { pd = pd - 1; }
            else if ch == "[" { bd = bd + 1; }
            else if ch == "]" && bd > 0 { bd = bd - 1; }
            else if ch == "<" { ad = ad + 1; }
            else if ch == ">" && ad > 0 { ad = ad - 1; }
        }
        k = k + 1;
    }
    return has_out, has_dst;
}

// gs_is_param_method reports whether token k is `<pname>.<m1>(` or
// `<pname>.<m2>(`.
fn gs_is_param_method(src: const u8[:], k: i64, pname: const u8[:],
                      m1: const u8[:], m2: const u8[:]) -> bool {
    if !gs_is_ident(src, k, pname) { return false; }
    if gs_is_other(src, gs_prev(k - 1), ".") { return false; }
    let dot = gs_next(k + 1);
    if !gs_is_other(src, dot, ".") { return false; }
    let meth = gs_next(dot + 1);
    if meth >= tk_count || tk_kind[meth] != TK_IDENT { return false; }
    let mw = tok_of(src, meth);
    if mw != m1 && mw != m2 { return false; }
    return gs_is_other(src, gs_next(meth + 1), "(");
}

// gs_is_return_false reports whether the `return` statement at ret_k
// returns literal `false` or a tuple ending in `, false`.
fn gs_is_return_false(src: const u8[:], ret_k: i64, body_close: i64) -> bool {
    var k = gs_next(ret_k + 1);
    var pd: i64 = 0;
    var bd: i64 = 0;
    var cd: i64 = 0;
    var prev_top: i64 = ret_k;
    var last_top: i64 = -1;
    while k < body_close {
        if tk_kind[k] == TK_COMMENT { k = k + 1; continue; }
        if pd == 0 && bd == 0 && cd == 0 {
            if gs_is_other(src, k, ";") || gs_is_other(src, k, "}") { break; }
            prev_top = last_top;
            last_top = k;
        }
        if tk_kind[k] == TK_OTHER {
            let ch = tok_of(src, k);
            if ch == "(" { pd = pd + 1; }
            else if ch == ")" && pd > 0 { pd = pd - 1; }
            else if ch == "[" { bd = bd + 1; }
            else if ch == "]" && bd > 0 { bd = bd - 1; }
            else if ch == "{" { cd = cd + 1; }
            else if ch == "}" && cd > 0 { cd = cd - 1; }
        }
        k = k + 1;
    }
    if last_top < 0 || !gs_is_ident(src, last_top, "false") { return false; }
    if prev_top < 0 { return true; }
    return gs_is_other(src, prev_top, ",");
}

// gs_in_same_loop_as_mut reports whether ret_k sits inside a while/for
// loop body within [body_open..body_close) that also contains a
// push/append mutation on pname.
fn gs_in_same_loop_as_mut(src: const u8[:], body_open: i64, body_close: i64,
                          ret_k: i64, pname: const u8[:]) -> bool {
    var k = body_open + 1;
    while k < ret_k {
        if gs_is_ident(src, k, "while")
            || (gs_is_ident(src, k, "for")
                && !gs_is_ident(src, gs_prev(k - 1), "const")) {
            var h = gs_next(k + 1);
            var pd: i64 = 0;
            var bd: i64 = 0;
            var lo: i64 = -1;
            while h < body_close {
                if tk_kind[h] == TK_OTHER {
                    let ch = tok_of(src, h);
                    if ch == "(" { pd = pd + 1; }
                    else if ch == ")" && pd > 0 { pd = pd - 1; }
                    else if ch == "[" { bd = bd + 1; }
                    else if ch == "]" && bd > 0 { bd = bd - 1; }
                    else if ch == "{" && pd == 0 && bd == 0 { lo = h; break; }
                    else if ch == ";" && pd == 0 && bd == 0 { break; }
                }
                h = h + 1;
            }
            if lo > k {
                let lc = gs_match_close(src, lo, "{", "}");
                if lc > ret_k && ret_k > lo {
                    var m = lo + 1;
                    while m < lc {
                        if gs_is_param_method(src, m, pname, "push", "append") {
                            return true;
                        }
                        m = m + 1;
                    }
                }
            }
        }
        k = k + 1;
    }
    return false;
}

// gs_rule_out_hygiene runs GS005: inside a fn with mutable ref param
// `out` or `dst` that calls push/append on it, flag `return false` or
// `return ..., false` (after mutation or inside a mutating loop) when
// the fn has no `defer` and no `.clear()` / `.resize(` on that param.
fn gs_rule_out_hygiene(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs005 = reg_must("GS005");
    var i: i64 = 0;
    while i < tk_count {
        if gs_is_ident(src, i, "fn") {
            let name_k, params_open, body_open, body_close =
                gs_find_fn_body(src, i);
            let _ = name_k;
            if body_open >= 0 {
                let params_close = gs_match_close(src, params_open, "(", ")");
                let has_out, has_dst =
                    gs_scan_out_params(src, params_open, params_close);
                if has_out || has_dst {
                    var has_defer = false;
                    var out_first_mut: i64 = -1;
                    var out_cleaned = false;
                    var dst_first_mut: i64 = -1;
                    var dst_cleaned = false;
                    var k = body_open + 1;
                    while k < body_close {
                        if gs_is_ident(src, k, "defer") {
                            has_defer = true;
                            break;
                        }
                        if has_out {
                            if out_first_mut < 0
                                && gs_is_param_method(src, k, "out",
                                                      "push", "append") {
                                out_first_mut = k;
                            }
                            if gs_is_param_method(src, k, "out",
                                                  "clear", "resize") {
                                out_cleaned = true;
                            }
                        }
                        if has_dst {
                            if dst_first_mut < 0
                                && gs_is_param_method(src, k, "dst",
                                                      "push", "append") {
                                dst_first_mut = k;
                            }
                            if gs_is_param_method(src, k, "dst",
                                                  "clear", "resize") {
                                dst_cleaned = true;
                            }
                        }
                        k = k + 1;
                    }
                    let out_dirty = has_out && out_first_mut >= 0 && !out_cleaned;
                    let dst_dirty = has_dst && dst_first_mut >= 0 && !dst_cleaned;
                    if !has_defer && (out_dirty || dst_dirty) {
                        k = body_open + 1;
                        while k < body_close {
                            if gs_is_ident(src, k, "return")
                                && gs_is_return_false(src, k, body_close) {
                                let hit_out = out_dirty && (k > out_first_mut
                                    || gs_in_same_loop_as_mut(src, body_open,
                                                              body_close, k, "out"));
                                let hit_dst = dst_dirty && (k > dst_first_mut
                                    || gs_in_same_loop_as_mut(src, body_open,
                                                              body_close, k, "dst"));
                                if hit_out || hit_dst {
                                    rep(out, gs005, file_idx, tk_line[k],
                                        tok_col_of(src, tk_start[k]));
                                }
                            }
                            k = k + 1;
                        }
                    }
                }
                i = body_close + 1;
                continue;
            }
        }
        i = i + 1;
    }
}

// =====================================================================
// GS006: Structured boundary bypass
// =====================================================================

// gs_is_boundary_name reports whether identifier orig names a structured
// protocol boundary (header, cookie, JWT, JSON, or URL).
fn gs_is_boundary_name(orig: const u8[:], low_buf: u8[>..]&) -> bool {
    low_buf.resize(0, 0);
    lower_of(orig, low_buf);
    let low = low_buf[..];
    return gs_has_suffix_word(orig, low, "header")
        || gs_has_suffix_word(orig, low, "headers")
        || gs_has_suffix_word(orig, low, "cookie")
        || gs_has_suffix_word(orig, low, "cookies")
        || gs_has_suffix_word(orig, low, "jwt")
        || gs_has_suffix_word(orig, low, "raw_json")
        || gs_has_suffix_word(orig, low, "json_body")
        || gs_has_suffix_word(orig, low, "raw_url")
        || gs_has_suffix_word(orig, low, "request_url");
}

// gs_first_arg_terminal_ident inspects the first argument of a call
// starting at arg_start (just after `(`) and returns its terminal
// identifier token index (e.g. `raw_json` in `raw_json[..]`, `header`
// in `req.header("Cookie")`), or -1 when not an identifier chain.
fn gs_first_arg_terminal_ident(src: const u8[:], arg_start: i64) -> i64 {
    var k = gs_next(arg_start);
    if k >= tk_count || tk_kind[k] != TK_IDENT { return -1; }
    var last_id = k;
    var cur = gs_next(k + 1);
    while cur < tk_count {
        if gs_is_other(src, cur, ".") {
            let nxt = gs_next(cur + 1);
            if nxt < tk_count && tk_kind[nxt] == TK_IDENT {
                last_id = nxt;
                cur = gs_next(nxt + 1);
                continue;
            }
            break;
        } else if gs_is_pair(src, cur, ":", ":") {
            let nxt = gs_next(cur + 2);
            if nxt < tk_count && tk_kind[nxt] == TK_IDENT {
                last_id = nxt;
                cur = gs_next(nxt + 1);
                continue;
            }
            break;
        } else if gs_is_other(src, cur, "[") {
            let cl = gs_match_close(src, cur, "[", "]");
            if cl < 0 { break; }
            cur = gs_next(cl + 1);
            continue;
        } else if gs_is_other(src, cur, "(") {
            let cl = gs_match_close(src, cur, "(", ")");
            if cl < 0 { break; }
            cur = gs_next(cl + 1);
            continue;
        }
        break;
    }
    return last_id;
}

// gs_rule_boundary_bypass runs GS006: `.find(` / `find(` / `contains(`
// on structured boundary identifiers, and direct `.headers.push(`.
fn gs_rule_boundary_bypass(src: const u8[:], file_idx: i64,
                           out: Finding[>..]&) {
    let gs006 = reg_must("GS006");
    var low_buf: u8[>..] = [];
    var i: i64 = 0;
    while i < tk_count {
        if tk_kind[i] == TK_IDENT && is_call(src, i) && !gs_is_ufcs_fn_def(src, i) {
            let w = tok_of(src, i);
            if w == "find" || w == "contains" {
                let prev = gs_prev(i - 1);
                if gs_is_other(src, prev, ".") {
                    // Method call: <recv>.find(...) or <recv>.contains(...)
                    var r = gs_prev(prev - 1);
                    while r >= 0 && (gs_is_other(src, r, "]")
                                     || gs_is_other(src, r, ")")) {
                        let open = if tok_of(src, r) == "]" {
                            gs_match_open_back(src, r, "[", "]")
                        } else {
                            gs_match_open_back(src, r, "(", ")")
                        };
                        if open < 0 { r = -1; break; }
                        r = gs_prev(open - 1);
                    }
                    if r >= 0 && tk_kind[r] == TK_IDENT
                        && gs_is_boundary_name(tok_of(src, r), low_buf) {
                        rep(out, gs006, file_idx, tk_line[i],
                            tok_col_of(src, tk_start[i]));
                    }
                } else {
                    // Free call: find(<arg1>, ...) or contains(<arg1>, ...)
                    let arg_id = gs_first_arg_terminal_ident(src, i + 2);
                    if arg_id >= 0 && tk_kind[arg_id] == TK_IDENT
                        && gs_is_boundary_name(tok_of(src, arg_id), low_buf) {
                        rep(out, gs006, file_idx, tk_line[i],
                            tok_col_of(src, tk_start[i]));
                    }
                }
            }
        } else if gs_is_other(src, i, ".") {
            let h = gs_next(i + 1);
            let d2 = gs_next(h + 1);
            let p = gs_next(d2 + 1);
            let lp = gs_next(p + 1);
            if gs_is_ident(src, h, "headers")
                && gs_is_other(src, d2, ".")
                && gs_is_ident(src, p, "push")
                && gs_is_other(src, lp, "(") {
                rep(out, gs006, file_idx, tk_line[h],
                    tok_col_of(src, tk_start[h]));
            }
        }
        i = i + 1;
    }
}

// =====================================================================
// GS007: Hardcoded PRNG seed in security generator
// =====================================================================

// gs_is_sec_gen_fn reports whether lowercased fn name indicates a
// security-sensitive generator (nonce, jti, token, csrf, session,
// ticket, challenge, or salt).
fn gs_is_sec_gen_fn(name: const u8[:], low_buf: u8[>..]&) -> bool {
    low_buf.resize(0, 0);
    lower_of(name, low_buf);
    let low = low_buf[..];
    return has_word(low, "nonce") || has_word(low, "jti")
        || has_word(low, "token") || has_word(low, "csrf")
        || has_word(low, "session") || has_word(low, "ticket")
        || has_word(low, "challenge") || has_word(low, "salt");
}

// gs_is_cast_ident reports whether w is a type/cast keyword allowed
// inside a purely literal numeric seed expression (e.g. `0x1234 as u64`).
fn gs_is_cast_ident(w: const u8[:]) -> bool {
    return w == "as" || w == "u64" || w == "i64" || w == "u32" || w == "i32"
        || w == "u16" || w == "i16" || w == "u8" || w == "i8";
}

// gs_is_literal_seed_expr reports whether tokens in [start_k..end_k)
// form a constant numeric seed expression (at least one TK_NUMBER and
// no non-cast identifiers).
fn gs_is_literal_seed_expr(src: const u8[:], start_k: i64, end_k: i64) -> bool {
    var has_num = false;
    var k = start_k;
    while k < end_k {
        if tk_kind[k] == TK_NUMBER {
            has_num = true;
        } else if tk_kind[k] == TK_IDENT {
            if !gs_is_cast_ident(tok_of(src, k)) { return false; }
        }
        k = k + 1;
    }
    return has_num;
}

// gs_rule_prng_seed runs GS007: inside a security-generator fn, flag
// WyRand initialized with a numeric literal seed (`WyRand { state: 0x... }`
// or `WyRand(1234)`).
fn gs_rule_prng_seed(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    let gs007 = reg_must("GS007");
    var low_buf: u8[>..] = [];
    var i: i64 = 0;
    while i < tk_count {
        if gs_is_ident(src, i, "fn") {
            let name_k, params_open, body_open, body_close =
                gs_find_fn_body(src, i);
            let _ = params_open;
            if body_open >= 0 {
                if gs_is_sec_gen_fn(tok_of(src, name_k), low_buf) {
                    var k = body_open + 1;
                    while k < body_close {
                        if gs_is_ident(src, k, "WyRand") {
                            let nxt = gs_next(k + 1);
                            if gs_is_other(src, nxt, "{") {
                                let cl = gs_match_close(src, nxt, "{", "}");
                                if cl > nxt && cl < body_close {
                                    // Look for `state: <literal_expr>`.
                                    var f = gs_next(nxt + 1);
                                    while f < cl {
                                        if gs_is_ident(src, f, "state") {
                                            let col = gs_next(f + 1);
                                            if is_single_colon(src, col) {
                                                var ve = col + 1;
                                                var d: i64 = 0;
                                                while ve < cl {
                                                    if tk_kind[ve] == TK_OTHER {
                                                        let ch = tok_of(src, ve);
                                                        if ch == "(" || ch == "[" { d = d + 1; }
                                                        else if (ch == ")" || ch == "]") && d > 0 { d = d - 1; }
                                                        else if ch == "," && d == 0 { break; }
                                                    }
                                                    ve = ve + 1;
                                                }
                                                if gs_is_literal_seed_expr(src, col + 1, ve) {
                                                    rep(out, gs007, file_idx, tk_line[k],
                                                        tok_col_of(src, tk_start[k]));
                                                }
                                                break;
                                            }
                                        }
                                        f = f + 1;
                                    }
                                }
                            } else if gs_is_other(src, nxt, "(") {
                                let cl = gs_match_close(src, nxt, "(", ")");
                                if cl > nxt && cl < body_close {
                                    if gs_is_literal_seed_expr(src, nxt + 1, cl) {
                                        rep(out, gs007, file_idx, tk_line[k],
                                            tok_col_of(src, tk_start[k]));
                                    }
                                }
                            }
                        }
                        k = k + 1;
                    }
                }
                i = body_close + 1;
                continue;
            }
        }
        i = i + 1;
    }
}

// =====================================================================
// Entrypoint
// =====================================================================

// rule_goose_native runs all Goose-native security rules GS001..GS007.
fn rule_goose_native(src: const u8[:], file_idx: i64, out: Finding[>..]&) {
    gs_rule_ct_cmp(src, file_idx, out);
    gs_rule_secret_wipe(src, file_idx, out);
    gs_rule_silent_drop(src, file_idx, out);
    gs_rule_unbounded_growth(src, file_idx, out);
    gs_rule_out_hygiene(src, file_idx, out);
    gs_rule_boundary_bypass(src, file_idx, out);
    gs_rule_prng_seed(src, file_idx, out);
}
