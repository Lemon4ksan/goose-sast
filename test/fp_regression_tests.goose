// Regression tests for false-positive fixes in G101, S104, and G109.
namespace fp_regression_tests;

import std;
import sast from "..";
import semver from "rekanalar/goose-semver@v1.0.1";
import sast_checks;

fn fp_regression_tests() {
    // G101: true positives still report.
    sast_checks::check(
        sast_checks::count_rule("let password = \"hunter2hunter2\";\n", "G101") == 1,
        "G101 direct let assignment"
    );
    sast_checks::check(
        sast_checks::count_rule("const api_token: const u8[:] = \"tok_live_999\";\n", "G101") == 1,
        "G101 typed const assignment"
    );
    sast_checks::check(
        sast_checks::count_rule("let c = Cfg { secret: \"supersecret\" };\n", "G101") == 1,
        "G101 struct field literal"
    );
    sast_checks::check(
        sast_checks::count_rule("let password = (\"hunter2\");\n", "G101") == 1,
        "G101 parenthesized string literal"
    );

    // G101: comparisons, match arms, module qualifiers, call args, and
    // non-credential predicates/protocol constants stay silent.
    sast_checks::check(
        sast_checks::count_rule("if token == \"eol\" { return; }\n", "G101") == 0,
        "G101 skips == comparison"
    );
    sast_checks::check(
        sast_checks::count_rule("if token != \"eol\" { return; }\n", "G101") == 0,
        "G101 skips != comparison"
    );
    sast_checks::check(
        sast_checks::count_rule("AccessToken => \"&token_type_hint=access_token\",\n", "G101") == 0,
        "G101 skips match arm =>"
    );
    sast_checks::check(
        sast_checks::count_rule("copy_header_token(http::header(resp, \"Content-Length\"), out);\n", "G101") == 0,
        "G101 skips module qualifier :: inside call"
    );
    sast_checks::check(
        sast_checks::count_rule("let is_secret = name.eq_ascii_fold(\"authorization\");\n", "G101") == 0,
        "G101 skips is_* predicate and method call arg"
    );
    sast_checks::check(
        sast_checks::count_rule("var secret, ok = hpke_extract(salt, \"secret\", []);\n", "G101") == 0,
        "G101 skips call return binding"
    );
    sast_checks::check(
        sast_checks::count_rule("let password = read_secret(\"db_password\");\n", "G101") == 0,
        "G101 skips secret-store lookup argument"
    );
    sast_checks::check(
        sast_checks::count_rule("const HEADER_SEC_PRIVATE_STATE_TOKEN: const u8[:] = \"Sec-Private-State-Token\";\n", "G101") == 0,
        "G101 skips HEADER_* protocol constant"
    );
    sast_checks::check(
        sast_checks::count_rule("const SCHEME_PRIVATE_TOKEN: const u8[:] = \"PrivateToken\";\n", "G101") == 0,
        "G101 skips SCHEME_* protocol constant"
    );
    sast_checks::check(
        sast_checks::count_rule("const DPOP_ERR_INVALID_TOKEN: const u8[:] = \"invalid_token\";\n", "G101") == 0,
        "G101 skips *_ERR_* error constant"
    );

    // S104: PEM header built from pieces so the test file holds no whole shape.
    var doc_ex: u8[>..] = [];
    sast_checks::put(doc_ex, "//   pem = \"-----BE");
    sast_checks::put(doc_ex, "GIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----\\n\"\n");
    sast_checks::put(doc_ex, "//   returns: ok = true\n");
    sast_checks::check(
        sast_checks::s_count(doc_ex[..], "S104") == 0,
        "S104 skips doc comment example with no key body"
    );

    var commented_key: u8[>..] = [];
    sast_checks::put(commented_key, "// -----BE");
    sast_checks::put(commented_key, "GIN RSA PRIVATE KEY-----\n");
    sast_checks::put(commented_key, "// MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\n");
    sast_checks::check(
        sast_checks::s_count(commented_key[..], "S104") == 1,
        "S104 flags commented PEM key carrying base64 body"
    );

    var code_key: u8[>..] = [];
    sast_checks::put(code_key, "let k = \"-----BE");
    sast_checks::put(code_key, "GIN EC PRIVATE KEY-----\";\n");
    sast_checks::check(
        sast_checks::s_count(code_key[..], "S104") == 1,
        "S104 flags PEM private key header in code"
    );

    // G109: strict tier by default, still active in strict/all, skips masked casts.
    sast_checks::check(
        sast_checks::count_rule_profile("let c = x as! i8;\n", "G109", sast::PROFILE_DEFAULT) == 0,
        "G109 stays out of default profile"
    );
    sast_checks::check(
        sast_checks::count_rule_profile("let c = x as! i8;\n", "G109", sast::PROFILE_STRICT) == 1,
        "G109 reports unmasked cast in strict profile"
    );
    sast_checks::check(
        sast_checks::count_rule_profile("let b = (x & 0xFF) as! u8;\n", "G109", sast::PROFILE_STRICT) == 0,
        "G109 skips 0xFF-masked cast to u8"
    );
    sast_checks::check(
        sast_checks::count_rule_profile("let b = ((x >> 8) & 7) as! u32;\n", "G109", sast::PROFILE_STRICT) == 0,
        "G109 skips small-masked cast to u32"
    );
    sast_checks::check(
        sast_checks::count_rule_profile("let b = (x & 0x1FF) as! u8;\n", "G109", sast::PROFILE_STRICT) == 1,
        "G109 flags mask wider than target type"
    );

    // Suppression word-boundary: "nanoseconds" must not act as "nosec".
    sast_checks::check(
        sast_checks::count_rule("let h = md5(x); // 1000 nanoseconds\n", "G401") == 1,
        "nanoseconds comment does not suppress G401"
    );
    sast_checks::check(
        sast_checks::count_rule("let h = md5(x); // nosec G401 - RFC 7616\n", "G401") == 0,
        "explicit nosec G401 suppresses G401"
    );
}
