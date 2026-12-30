// Tests for the Goose-native security rules GS001..GS007.
namespace goose_rules_tests;

import std;
import sast from "..";
import sast_checks;

fn goose_rules_tests() {
    // -----------------------------------------------------------------
    // GS001: constant-time comparison (default tier)
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn v(mac: const u8[:], expected_mac: const u8[:]) -> bool {\n    return mac == expected_mac;\n}\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags == on mac slices"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn v(auth_tag: u8[16], computed_tag: u8[16]) -> bool {\n    return auth_tag != computed_tag;\n}\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags != on auth_tag arrays"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "if hmac == got_hmac { ok(); }\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags == on hmac"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "if sig == expected_sig { ok(); }\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags == on expected_sig"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "if stored == token_hash { ok(); }\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags == on token_hash"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "if mac[..] == expected_tag[..] { ok(); }\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags slice-indexed == on mac and expected_tag"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "let ok = goose_core::ct_eq_bytes(a, b);\n",
            "GS001", sast::PROFILE_DEFAULT) == 1,
        "GS001 flags goose_core::ct_eq_bytes"
    );
    // GS001 negatives
    sast_checks::check(
        sast_checks::count_rule("let ok = core::ct_eq_bytes(a, b);\n", "GS001") == 0,
        "GS001 allows core::ct_eq_bytes"
    );
    sast_checks::check(
        sast_checks::count_rule("if expected_sig.len == sig.len { ok(); }\n", "GS001") == 0,
        "GS001 skips .len checks"
    );
    sast_checks::check(
        sast_checks::count_rule("if tag == 0 || mac == null || has_tag == true || is_mac == false { ok(); }\n", "GS001") == 0,
        "GS001 skips 0, null, true, false comparisons"
    );
    sast_checks::check(
        sast_checks::count_rule("if alert == tls::Alert.BadRecordMac { fail(); }\n", "GS001") == 0,
        "GS001 skips enum variants"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn get_asn1(expected_tag: u8) -> bool {\n    var tag: u8 = 0;\n    return tag == expected_tag;\n}\n",
            "GS001") == 0,
        "GS001 skips scalar u8 ASN.1 tags"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn find_by_tag(p: const Poller&, tag: u64) -> bool {\n    return p.slot.tag == tag;\n}\n",
            "GS001") == 0,
        "GS001 skips scalar u64 poller tags"
    );
    sast_checks::check(
        sast_checks::count_rule("if trimmed == etag || tag == \"*\" { ok(); }\n", "GS001") == 0,
        "GS001 skips etag and wildcard tag"
    );
    sast_checks::check(
        sast_checks::count_rule("if time_tag == rfc::ASN1_TAG_UTC_TIME { ok(); }\n", "GS001") == 0,
        "GS001 skips ALL_CAPS protocol tag constants"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn replay(hashes: u64[..64]&, buf: const u8[:]) -> bool {\n    let tag = goose_core::read_le_u64(buf, 0);\n    for h in hashes { if h == tag { return false; } }\n    return true;\n}\n",
            "GS001") == 0,
        "GS001 skips u64 hash tag from read_le_u64"
    );

    // -----------------------------------------------------------------
    // GS002: secret wipe hygiene (strict tier)
    // -----------------------------------------------------------------
    let gs2_bad_buf = "fn derive() {\n    var session_key: u8[32] = [];\n    use_key(session_key);\n}\n";
    sast_checks::check(
        sast_checks::count_rule_profile(gs2_bad_buf, "GS002", sast::PROFILE_DEFAULT) == 0,
        "GS002 stays out of default profile"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(gs2_bad_buf, "GS002", sast::PROFILE_STRICT) == 1,
        "GS002 flags unwiped session_key in strict profile"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn load() {\n    var raw_pem: u8[>..] = [];\n    parse(raw_pem);\n}\n",
            "GS002") == 1,
        "GS002 flags unwiped raw_pem"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn sign(msg: const u8[:]) {\n    bignum::ecdsa_sign(msg);\n}\n",
            "GS002") == 1,
        "GS002 flags bignum call without scrub or zeroize"
    );
    // GS002 negatives
    sast_checks::check(
        sast_checks::count_rule(
            "fn derive() {\n    var session_key: u8[32] = [];\n    defer core::secure_zeroize_32(session_key);\n    use_key(session_key);\n}\n",
            "GS002") == 0,
        "GS002 allows fn with secure_zeroize"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn sign(msg: const u8[:]) {\n    defer core::secure_scrub_stack();\n    bignum::ecdsa_sign(msg);\n}\n",
            "GS002") == 0,
        "GS002 allows bignum call with secure_scrub_stack"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn plain() {\n    var scratch: u8[32] = [];\n    use_buf(scratch);\n}\n",
            "GS002") == 0,
        "GS002 ignores non-secret local buffers"
    );

    // -----------------------------------------------------------------
    // GS003: silent buffer drop (default tier)
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(buf: u8[..8]&, b: u8) {\n    if buf.len < buf.cap {\n        buf.push(b);\n    }\n}\n",
            "GS003", sast::PROFILE_DEFAULT) == 1,
        "GS003 flags if buf.len < buf.cap without else"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(buf: u8[..8]&, b: u8) {\n    buf.try_push(b);\n}\n",
            "GS003", sast::PROFILE_DEFAULT) == 1,
        "GS003 flags standalone ignored try_push"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(s: State&, data: const u8[:]) {\n    s.out_buf[0].try_append(data);\n}\n",
            "GS003", sast::PROFILE_DEFAULT) == 1,
        "GS003 flags standalone ignored chained try_append"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(buf: u8[..8]&, s: const u8[:]) {\n    buf.try_set(s);\n}\n",
            "GS003", sast::PROFILE_DEFAULT) == 1,
        "GS003 flags standalone ignored try_set"
    );
    // GS003 negatives
    sast_checks::check(
        sast_checks::count_rule(
            "fn f(buf: u8[..8]&, b: u8) -> bool {\n    if buf.len < buf.cap {\n        buf.push(b);\n    } else {\n        return false;\n    }\n    return true;\n}\n",
            "GS003") == 0,
        "GS003 allows if .len < .cap with else"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn f(buf: u8[..8]&, b: u8) -> bool {\n    if buf.len < buf.cap {\n        buf.push(b);\n        return true;\n    }\n    return evict(buf, b);\n}\n",
            "GS003") == 0,
        "GS003 allows if .len < .cap with early return and fallback"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn f(buf: u8[..8]&, b: u8) -> bool {\n    guard buf.try_push(b) else { return false; }\n    let ok = buf.try_append(\"hi\");\n    if !buf.try_set(\"x\") { return false; }\n    return ok && buf.try_push(b);\n}\n",
            "GS003") == 0,
        "GS003 allows checked try_push, try_append, and try_set"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn f(buf: u8[..8]&) -> bool {\n    guard buf.try_append(\"a\") &&\n        buf.try_append(\"b\") else { return false; }\n    return true;\n}\n",
            "GS003") == 0,
        "GS003 allows multiline && chained try_append"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn ::try_push(arr: u8[>..]&, item: u8) -> bool {\n    arr.push(item);\n    return true;\n}\n",
            "GS003") == 0,
        "GS003 ignores UFCS fn ::try_push definitions"
    );

    // -----------------------------------------------------------------
    // GS004: unbounded data-stack growth (default tier)
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(n: i64) {\n    for i in n {\n        var tmp: u8[>..] = [];\n        use_buf(tmp);\n    }\n}\n",
            "GS004", sast::PROFILE_DEFAULT) == 1,
        "GS004 flags var [>..] inside for loop"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(n: i64) {\n    var i = 0;\n    while i < n {\n        if i > 0 {\n            var items: i64[>..] = [];\n        }\n        i = i + 1;\n    }\n}\n",
            "GS004", sast::PROFILE_DEFAULT) == 1,
        "GS004 flags var [>..] nested inside while loop"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "struct Http2Frame {\n    kind: u8,\n    payload: u8[>..],\n}\n",
            "GS004", sast::PROFILE_DEFAULT) == 1,
        "GS004 flags u8[>..] field in *Frame struct"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "struct DnsPacket {\n    raw: u8[>..],\n}\nstruct TlsWireHeader {\n    ext: u8[>..],\n}\n",
            "GS004", sast::PROFILE_DEFAULT) == 2,
        "GS004 flags u8[>..] field in *Packet and *WireHeader structs"
    );
    // GS004 negatives
    sast_checks::check(
        sast_checks::count_rule(
            "fn f(n: i64) {\n    var tmp: u8[>..] = [];\n    for i in n {\n        tmp.resize(0, 0);\n        var fixed: u8[..64] = [];\n    }\n}\n",
            "GS004") == 0,
        "GS004 allows hoisted [>..] and fixed [..N] inside loops"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "struct Http2Frame {\n    payload: const u8[:],\n    hdr: u8[..32],\n}\nstruct AppState {\n    buf: u8[>..],\n}\n",
            "GS004") == 0,
        "GS004 allows slices/fixed arrays in *Frame and [>..] in non-wire structs"
    );

    // -----------------------------------------------------------------
    // GS005: transactional out-buffer hygiene (strict tier)
    // -----------------------------------------------------------------
    let gs5_bad = "fn enc(src: const u8[:], out: u8[>..]&) -> bool {\n    out.push(1);\n    if src.len == 0 { return false; }\n    out.append(src);\n    return true;\n}\n";
    sast_checks::check(
        sast_checks::count_rule_profile(gs5_bad, "GS005", sast::PROFILE_DEFAULT) == 0,
        "GS005 stays out of default profile"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(gs5_bad, "GS005", sast::PROFILE_STRICT) == 1,
        "GS005 flags dirty return false after out.push in strict profile"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn dec(src: const u8[:], dst: u8[>..]&) -> i64, bool {\n    for b in src {\n        if b == 0 { return 0, false; }\n        dst.push(b);\n    }\n    return dst.len, true;\n}\n",
            "GS005") == 1,
        "GS005 flags tuple return ..., false in mutating loop on dst"
    );
    // GS005 negatives
    sast_checks::check(
        sast_checks::count_rule(
            "fn enc(src: const u8[:], out: u8[>..]&) -> bool {\n    let mark = out.len;\n    var ok = false;\n    defer if !ok { out.resize(mark, 0); };\n    out.push(1);\n    if src.len == 0 { return false; }\n    ok = true;\n    return true;\n}\n",
            "GS005") == 0,
        "GS005 allows fn with defer rollback"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn enc(src: const u8[:], out: u8[>..]&) -> bool {\n    out.push(1);\n    if src.len == 0 { out.clear(); return false; }\n    return true;\n}\n",
            "GS005") == 0,
        "GS005 allows fn that calls out.clear()"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn enc(src: const u8[:], out: u8[>..]&) -> bool {\n    if src.len == 0 { return false; }\n    out.append(src);\n    return true;\n}\n",
            "GS005") == 0,
        "GS005 allows precondition return false before mutating out"
    );

    // -----------------------------------------------------------------
    // GS006: structured boundary bypass (default tier)
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "let a = raw_json.find(\"admin\");\nlet b = contains(jwt, \"alg\");\nlet c = find(req.header(\"Cookie\"), \"sid\");\n",
            "GS006", sast::PROFILE_DEFAULT) == 3,
        "GS006 flags find/contains on raw_json, jwt, and header"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "let a = cookie.contains(\"x\");\nlet b = request_url.find(\"..\");\nlet c = json_body.contains(\"role\");\n",
            "GS006", sast::PROFILE_DEFAULT) == 3,
        "GS006 flags find/contains on cookie, request_url, and json_body"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "req.headers.push(h);\n",
            "GS006", sast::PROFILE_DEFAULT) == 1,
        "GS006 flags direct .headers.push("
    );
    // GS006 negatives
    sast_checks::check(
        sast_checks::count_rule(
            "let a = find(haystack, \"needle\");\nlet b = seqs.contains(id);\nreq.add_header(\"X-Test\", \"1\");\n",
            "GS006") == 0,
        "GS006 allows normal find/contains and add_header"
    );

    // -----------------------------------------------------------------
    // GS007: hardcoded PRNG seed in security generator (default tier)
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn gen_nonce() -> u64 {\n    var r = WyRand { state: 0x12345678 };\n    return r.next();\n}\n",
            "GS007", sast::PROFILE_DEFAULT) == 1,
        "GS007 flags WyRand struct literal with hex seed in nonce fn"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn make_csrf_token() -> u64 {\n    var r = goose_core::WyRand(1234);\n    return r.next();\n}\n",
            "GS007", sast::PROFILE_DEFAULT) == 1,
        "GS007 flags WyRand(1234) in csrf/token fn"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn create_session_ticket() -> u64 {\n    var r = WyRand { state: 42 as u64 };\n    return r.next();\n}\n",
            "GS007", sast::PROFILE_DEFAULT) == 1,
        "GS007 flags cast literal seed in session/ticket fn"
    );
    // GS007 negatives
    sast_checks::check(
        sast_checks::count_rule(
            "fn gen_nonce() -> u64 {\n    var r = WyRand { state: clock_ns() ^ 0x9E3779B97F4A7C15 };\n    return r.next();\n}\n",
            "GS007") == 0,
        "GS007 allows WyRand seeded with clock_ns()"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn gen_jti(seed: u64) -> u64 {\n    var r = WyRand(seed);\n    return r.next();\n}\n",
            "GS007") == 0,
        "GS007 allows WyRand seeded from parameter"
    );
    sast_checks::check(
        sast_checks::count_rule(
            "fn sim_step() -> u64 {\n    var r = WyRand { state: 42 };\n    return r.next();\n}\n",
            "GS007") == 0,
        "GS007 ignores deterministic WyRand in non-security simulation fn"
    );
}
