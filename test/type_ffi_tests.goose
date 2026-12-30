// Unit tests for type-aware G109 (rules_go.goose) and C-shim / FFI
// boundary audit rule GS008 (rules_ffi.goose).
namespace type_ffi_tests;

import std;
import sast from "..";
import sast_checks;

// count_ffi_goose runs rule_ffi_goose on Goose source and counts GS008.
fn count_ffi_goose(src: const u8[:]) -> i64 {
    var fs: sast::Finding[>..] = [];
    sast::findings_reset();
    let fidx = sast::add_path("src/shim.goose");
    sast::tokenize(src);
    sast::rule_ffi_goose(src, fidx, fs);
    let want = sast::reg_must("GS008");
    var n: i64 = 0;
    for f in fs { if f.rule == want { n = n + 1; } }
    return n;
}

// count_ffi_c runs rule_ffi_c on C/header source and counts GS008.
fn count_ffi_c(src: const u8[:]) -> i64 {
    var fs: sast::Finding[>..] = [];
    sast::findings_reset();
    let fidx = sast::add_path("shim/native.c");
    sast::rule_ffi_c(src, fidx, fs);
    let want = sast::reg_must("GS008");
    var n: i64 = 0;
    for f in fs { if f.rule == want { n = n + 1; } }
    return n;
}

fn type_ffi_tests() {
    // -----------------------------------------------------------------
    // 1. Type-aware G109: widening casts NEVER fire.
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u8) { let y = x as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening u8 -> u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u16) { let y = x as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening u16 -> u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u8) { let y = x as! i16; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening u8 -> i16"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i8) { let y = x as! i32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening i8 -> i32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i16) { let y = x as! i32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening i16 -> i32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "const N: u8 = 7;\nfn f() { let y = N as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening typed const u8 -> u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f() { var b: u8 = 1; let y = (b) as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips parenthesized widening var u8 -> u32"
    );

    // -----------------------------------------------------------------
    // 2. Type-aware G109: same-width sign conversions NEVER fire.
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i32) { let y = x as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips same-width i32 -> u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u32) { let y = x as! i32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips same-width u32 -> i32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i8) { let y = x as! u8; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips same-width i8 -> u8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u16) { let y = x as! i16; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips same-width u16 -> i16"
    );

    // -----------------------------------------------------------------
    // 3. Type-aware G109: indexed array/slice element widening & narrowing.
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(i: i64) { let a: u8[32] = [0]; let v = a[i] as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips fixed-array element widening u8[32] -> u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(buf: const u8[:], i: i64) { let v = ((buf[i] as! u32) << 8) | (buf[i + 1] as! u32); }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips const u8[:] slice element widening to u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(buf: u8[>..]& ) { for b in buf { let v = b as! u32; } }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips for-loop element widening u8 -> u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(a: u64[4], i: i64) { let v = a[i] as! u16; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags array element narrowing u64[4] -> u16"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(buf: const u8[:], i: i64) { let b = buf[i]; let v = b as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 infers scalar u8 from indexed slice binding"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u8, y: u8) { let z = (x + y) as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips widening parenthesized arithmetic on u8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(m: u8[4][8], i: i64, j: i64) { let v = m[i][j] as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips 2D array element widening u8[4][8] -> u32"
    );

    // -----------------------------------------------------------------
    // 4. Type-aware G109: true narrowing, untyped, scoping, and masking.
    // -----------------------------------------------------------------
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i64) { let y = x as! i8; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags narrowing i64 -> i8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u64) { let y = x as! u16; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags narrowing u64 -> u16"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u32) { let y = x as! u8; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags narrowing u32 -> u8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "let c = x as! i8;\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags untyped narrowing x -> i8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i64) { let y = (x & 0xFF) as! u8; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 0,
        "G109 skips masked narrowing (x & 0xFF) as! u8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: u8) { let y = x as! u32; }\nfn g() { let z = x as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 does not leak parameter type across functions"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i64) { let x: u8 = x as! u8; let y = x as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 resolves shadowing initializer against outer i64 and later uses against u8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(b: u8) { let v = ((unknown_x + b) + b) as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags cast when nested parenthesized operand is unknown"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(a: u8[32]) { let v = a.len as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 still flags narrowing field access a.len as! u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile(
            "fn f(x: i64) { let v = (x as! u16) as! u32; }\n",
            "G109", sast::PROFILE_STRICT
        ) == 1,
        "G109 flags inner narrowing i64->u16 but skips outer widening u16->u32"
    );

    // -----------------------------------------------------------------
    // 5. GS008 on Goose `extern fn` bindings (rule_ffi_goose).
    // -----------------------------------------------------------------
    sast_checks::check(
        count_ffi_goose("extern fn strcpy(dst: u8&, src: const u8[:]) -> i64;\n") == 1,
        "GS008 flags direct extern fn strcpy"
    );
    sast_checks::check(
        count_ffi_goose("extern fn safe_copy(dst: u8&, src: const u8[:]) -> i64 = \"strcat\";\n") == 1,
        "GS008 flags postfix extern fn = strcat"
    );
    sast_checks::check(
        count_ffi_goose("extern fn run_cmd(\n    cmd: const u8[:],\n) -> i32 =\n    \"system\";\n") == 1,
        "GS008 flags multiline postfix extern fn = system"
    );
    sast_checks::check(
        count_ffi_goose("extern \"popen\" fn open_pipe(cmd: const u8[:]) -> i64;\n") == 1,
        "GS008 flags prefix extern popen"
    );
    sast_checks::check(
        count_ffi_goose("extern \"C\" fn strcpy(dst: u8&, src: const u8[:]) -> i64;\n") == 1,
        "GS008 flags extern C fn strcpy"
    );
    sast_checks::check(
        count_ffi_goose("extern fn strcpy(dst: u8&, src: const u8[:]) -> i64 = \"safe_copy\";\n") == 0,
        "GS008 honors safe explicit postfix C symbol"
    );
    var goose_bad: u8[>..] = [];
    sast_checks::put(goose_bad, "extern fn sprintf(b: u8&) -> i32;\n");
    sast_checks::put(goose_bad, "extern fn vsprintf(b: u8&) -> i32;\n");
    sast_checks::put(goose_bad, "extern fn gets(b: u8&) -> i64;\n");
    sast_checks::put(goose_bad, "extern fn atoi(s: const u8[:]) -> i32;\n");
    sast_checks::put(goose_bad, "extern fn atol(s: const u8[:]) -> i64;\n");
    sast_checks::put(goose_bad, "extern fn tmpnam(b: u8&) -> i64;\n");
    sast_checks::put(goose_bad, "extern fn mktemp(b: u8&) -> i64;\n");
    sast_checks::check(
        count_ffi_goose(goose_bad[..]) == 7,
        "GS008 flags all remaining unsafe extern fn symbols"
    );

    var goose_ok: u8[>..] = [];
    sast_checks::put(goose_ok, "extern fn native_crc32(init: u32, buf: const u8[:]) -> u32 = \"wing_crc32\";\n");
    sast_checks::put(goose_ok, "extern fn gs_sast_is_link(path: const u8[:]) -> i64;\n");
    sast_checks::put(goose_ok, "// extern fn strcpy(dst: u8&, src: const u8[:]) -> i64;\n");
    sast_checks::put(goose_ok, "let s = \"extern fn system(cmd: const u8[:]) -> i32;\";\n");
    sast_checks::put(goose_ok, "fn atoi(s: const u8[:]) -> i64 { return 0; }\n");
    sast_checks::check(
        count_ffi_goose(goose_ok[..]) == 0,
        "GS008 ignores safe extern fn, comments, strings, and non-extern fn"
    );

    // -----------------------------------------------------------------
    // 6. GS008 on C/header source (rule_ffi_c).
    // -----------------------------------------------------------------
    var c_bad: u8[>..] = [];
    sast_checks::put(c_bad, "void f(char *d, const char *s) {\n");
    sast_checks::put(c_bad, "    strcpy(d, s);\n");
    sast_checks::put(c_bad, "    strcat(d, s);\n");
    sast_checks::put(c_bad, "    sprintf(d, \"%s\", s);\n");
    sast_checks::put(c_bad, "    vsprintf(d, s, ap);\n");
    sast_checks::put(c_bad, "    gets(d);\n");
    sast_checks::put(c_bad, "    tmpnam(d);\n");
    sast_checks::put(c_bad, "    mktemp(d);\n");
    sast_checks::put(c_bad, "    int a = atoi(s);\n");
    sast_checks::put(c_bad, "    long b = atol(s);\n");
    sast_checks::put(c_bad, "}\n");
    sast_checks::check(
        count_ffi_c(c_bad[..]) == 9,
        "GS008 flags all 9 banned unsafe C calls"
    );

    var c_safe: u8[>..] = [];
    sast_checks::put(c_safe, "void safe(char *d, const char *s, size_t n) {\n");
    sast_checks::put(c_safe, "    strncpy(d, s, n);\n");
    sast_checks::put(c_safe, "    strncat(d, s, n);\n");
    sast_checks::put(c_safe, "    snprintf(d, n, \"%s\", s);\n");
    sast_checks::put(c_safe, "    vsnprintf(d, n, s, ap);\n");
    sast_checks::put(c_safe, "    fgets(d, (int)n, stdin);\n");
    sast_checks::put(c_safe, "    my_strcpy(d, s);\n");
    sast_checks::put(c_safe, "    long v = strtol(s, NULL, 10);\n");
    sast_checks::put(c_safe, "}\n");
    sast_checks::check(
        count_ffi_c(c_safe[..]) == 0,
        "GS008 ignores safe C variants and prefixed identifiers"
    );

    var c_wipe_bad: u8[>..] = [];
    sast_checks::put(c_wipe_bad, "void wipe(void) {\n");
    sast_checks::put(c_wipe_bad, "    memset(aes_key, 0, sizeof(aes_key));\n");
    sast_checks::put(c_wipe_bad, "    memset(&shared_secret, 0, 32);\n");
    sast_checks::put(c_wipe_bad, "    memset((void *)priv_buf, 0, 32);\n");
    sast_checks::put(c_wipe_bad, "    memset(ctx->nonce, 0, 12);\n");
    sast_checks::put(c_wipe_bad, "    memset(rng_seed, 0, 32);\n");
    sast_checks::put(c_wipe_bad, "    memset(user_pass, 0, 64);\n");
    sast_checks::put(c_wipe_bad, "    memset(sha_digest, 0, 32);\n");
    sast_checks::put(c_wipe_bad, "    memset(auth_tag, 0, 16);\n");
    sast_checks::put(c_wipe_bad, "    memset(hmac_buf, 0, 32);\n");
    sast_checks::put(c_wipe_bad, "    memset(api_token, 0, 32);\n");
    sast_checks::put(c_wipe_bad, "}\n");
    sast_checks::check(
        count_ffi_c(c_wipe_bad[..]) == 10,
        "GS008 flags memset on all 10 secret identifier words"
    );

    var c_wipe_ok: u8[>..] = [];
    sast_checks::put(c_wipe_ok, "void ok_wipe(struct ctx *c, uint8_t *buf, size_t key_len) {\n");
    sast_checks::put(c_wipe_ok, "    memset(buf, 0, key_len);\n");
    sast_checks::put(c_wipe_ok, "    memset(&c->addr, 0, sizeof(c->addr));\n");
    sast_checks::put(c_wipe_ok, "    memset(buf[key_idx], 0, 16);\n");
    sast_checks::put(c_wipe_ok, "    explicit_bzero(secret_key, 32);\n");
    sast_checks::put(c_wipe_ok, "    SecureZeroMemory(priv_key, 32);\n");
    sast_checks::put(c_wipe_ok, "}\n");
    sast_checks::check(
        count_ffi_c(c_wipe_ok[..]) == 0,
        "GS008 ignores non-secret memset, 3rd-arg secret len, and explicit_bzero"
    );

    var c_ignored: u8[>..] = [];
    sast_checks::put(c_ignored, "// strcpy(d, s); memset(secret_key, 0, 32);\n");
    sast_checks::put(c_ignored, "/* block comment:\n");
    sast_checks::put(c_ignored, " * strcat(d, s);\n");
    sast_checks::put(c_ignored, " * memset(priv_key, 0, 32);\n");
    sast_checks::put(c_ignored, " */\n");
    sast_checks::put(c_ignored, "const char *msg = \"sprintf(a, b) \\\" gets(x) memset(api_token, 0, 8)\";\n");
    sast_checks::put(c_ignored, "void f(char *buf) {\n");
    sast_checks::put(c_ignored, "    memset(/* secret_key */ buf, 0, 16);\n");
    sast_checks::put(c_ignored, "}\n");
    sast_checks::check(
        count_ffi_c(c_ignored[..]) == 0,
        "GS008 ignores comments and string literals in C source"
    );

    var c_tricky: u8[>..] = [];
    sast_checks::put(c_tricky, "// comment with \"unclosed quote\n");
    sast_checks::put(c_tricky, "const char *s = \"/* not a comment\";\n");
    sast_checks::put(c_tricky, "/* multiline\n");
    sast_checks::put(c_tricky, " * comment */\n");
    sast_checks::put(c_tricky, "void f(char *d, const char *p) { strcpy(d, p); }\n");
    var c_fs: sast::Finding[>..] = [];
    sast::findings_reset();
    let c_fidx = sast::add_path("shim/tricky.c");
    sast::rule_ffi_c(c_tricky[..], c_fidx, c_fs);
    sast_checks::check(
        c_fs.len == 1 && c_fs[0].line == 5,
        "GS008 flags unsafe call on exact line after comments and strings"
    );

    var c_upper: u8[>..] = [];
    sast_checks::put(c_upper, "void wipe_upper(uint8_t *PRIV_KEY) {\n");
    sast_checks::put(c_upper, "    memset(PRIV_KEY, 0, 32);\n");
    sast_checks::put(c_upper, "}\n");
    sast_checks::check(
        count_ffi_c(c_upper[..]) == 1,
        "GS008 matches secret memset identifiers case-insensitively"
    );
}
