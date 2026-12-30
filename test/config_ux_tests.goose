// The tests of per-path rule exclusions, GitHub Actions output and git ref safety.
namespace config_ux_tests;

import std;
import os;
import json;
import sast from "..";
import sast_checks;

// make_finding interns path and msg into the finding store and returns a Finding.
fn make_finding(rule_id: const u8[:], sev: i64, path: const u8[:],
                line: i64, col: i64, msg: const u8[:]) -> sast::Finding {
    let fidx = sast::add_path(path);
    let mat = sast::buf_texts.len;
    for b in msg { sast::buf_texts.push(b); }
    let mend = sast::buf_texts.len;
    return sast::Finding {
        rule: sast::reg_find(rule_id),
        sev: sev,
        conf: sast::CONF_HIGH,
        cwe: 0,
        file: fidx,
        line: line,
        col: col,
        msg: mat,
        msg_end: mend,
        fp: 0,
        fp_end: 0,
    };
}

// cfg_try runs read_config on text with mask and reports success plus error text.
fn cfg_try(text: const u8[:], mask: i64, err: u8[>..]&) -> bool {
    var o = sast::default_options();
    var pol: u8[>..] = [];
    var adv: u8[>..] = [];
    var rules: u8[>..] = [];
    return sast::read_config(text, mask, o, pol, adv, rules, err);
}

fn config_ux_tests() {
    // 1. Direct path_rules API: normalization, matching, aliases and reset.
    sast::path_rules_reset();
    sast_checks::check(!sast::path_rule_excluded("core/crypto/md5.goose", "G401"),
                       "empty path_rules excludes nothing");

    sast::path_rule_add("core/crypto/", "G401");
    sast::path_rule_add("tls\\legacy\\", "G109");
    sast::path_rule_add("net/bind/", "B104");
    sast::path_rule_add("", "G101");
    sast::path_rule_add("ignored/", "");

    sast_checks::check(sast::path_rule_excluded("core/crypto/md5.goose", "G401"),
                       "path_rule_excluded matches prefix with /");
    sast_checks::check(sast::path_rule_excluded("src/core/crypto/md5.goose", "G401"),
                       "path_rule_excluded matches substring with /");
    sast_checks::check(sast::path_rule_excluded("D:\\repo\\core\\crypto\\md5.goose", "G401"),
                       "path_rule_excluded normalizes Windows backslashes in path");
    sast_checks::check(sast::path_rule_excluded("tls/legacy/ciphers.goose", "G109"),
                       "path_rule_excluded normalizes Windows backslashes in pattern");
    sast_checks::check(sast::path_rule_excluded("tls\\legacy\\ciphers.goose", "G115"),
                       "path_rule_excluded resolves alias in query (G115 -> G109)");
    sast_checks::check(sast::path_rule_excluded("core/crypto/md5.goose", "B324"),
                       "path_rule_excluded resolves alias in query (B324 -> G401)");
    sast_checks::check(sast::path_rule_excluded("net\\bind\\srv.goose", "G102"),
                       "path_rule_excluded resolves alias in rule (B104 -> G102)");
    sast_checks::check(!sast::path_rule_excluded("http/headers.goose", "G401"),
                       "path_rule_excluded does not match unrelated path");
    sast_checks::check(!sast::path_rule_excluded("core/crypto/md5.goose", "G101"),
                       "path_rule_excluded does not match unrelated rule");
    sast_checks::check(!sast::path_rule_excluded("anything.goose", "G101"),
                       "empty path pattern does not match everything");

    sast::path_rules_reset();
    sast_checks::check(!sast::path_rule_excluded("core/crypto/md5.goose", "G401"),
                       "path_rules_reset clears all entries");

    // 2. read_config with valid path_rules.
    var err: u8[>..] = [];
    let good_cfg = "{ \"path_rules\": [ { \"path\": \"core/crypto/\", \"exclude\": \"G401,G109\" }, { \"path\": \"net\\\\bind\\\\\", \"exclude\": \"B104\" } ] }";
    sast_checks::check(cfg_try(good_cfg, 0, err) && err.len == 0,
                       "read_config accepts valid path_rules");
    sast_checks::check(sast::path_rule_excluded("core/crypto/sha1.goose", "G401"),
                       "read_config loads G401 path rule");
    sast_checks::check(sast::path_rule_excluded("core\\crypto\\sha1.goose", "G109"),
                       "read_config loads G109 path rule with backslash query");
    sast_checks::check(sast::path_rule_excluded("core/crypto/sha1.goose", "G115"),
                       "read_config path rule resolves alias G115");
    sast_checks::check(sast::path_rule_excluded("net/bind/a.goose", "G102"),
                       "read_config path rule resolves alias B104 -> G102");
    sast_checks::check(!sast::path_rule_excluded("http/a.goose", "G401"),
                       "read_config path rule leaves other paths active");

    // Empty path_rules array is valid.
    sast::path_rules_reset();
    err.resize(0, 0);
    sast_checks::check(cfg_try("{ \"path_rules\": [] }", 0, err) && err.len == 0,
                       "read_config accepts empty path_rules array");

    // Mask bit CFG_PATH_RULES prevents mutation while still validating.
    sast::path_rules_reset();
    err.resize(0, 0);
    sast_checks::check(cfg_try("{ \"path_rules\": [ { \"path\": \"core/\", \"exclude\": \"G401\" } ] }",
                               sast::CFG_PATH_RULES, err),
                       "read_config validates path_rules when masked");
    sast_checks::check(!sast::path_rule_excluded("core/a.goose", "G401"),
                       "CFG_PATH_RULES mask skips applying path_rules");
    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"core/\", \"exclude\": \"ZZ999\" } ] }",
                                sast::CFG_PATH_RULES, err),
                       "CFG_PATH_RULES mask still rejects unknown rule ID");

    // 3. read_config with invalid path_rules inputs.
    sast::path_rules_reset();
    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": \"core/\" }", 0, err) && err.len > 0,
                       "path_rules rejects string instead of array");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": 123 }", 0, err) && err.len > 0,
                       "path_rules rejects integer instead of array");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [42] }", 0, err) && err.len > 0,
                       "path_rules rejects non-object element");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"core/\", \"exclude\": \"G401\", \"extra\": \"x\" } ] }", 0, err)
                       && sast_checks::holds(err[..], "extra"),
                       "path_rules rejects unknown object key");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": 7, \"exclude\": \"G401\" } ] }", 0, err) && err.len > 0,
                       "path_rules rejects non-string path");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"core/\", \"exclude\": 7 } ] }", 0, err) && err.len > 0,
                       "path_rules rejects non-string exclude");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"\", \"exclude\": \"G401\" } ] }", 0, err) && err.len > 0,
                       "path_rules rejects empty path");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"core/\", \"exclude\": \"\" } ] }", 0, err) && err.len > 0,
                       "path_rules rejects empty exclude");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"core/\" } ] }", 0, err) && err.len > 0,
                       "path_rules rejects missing exclude key");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"exclude\": \"G401\" } ] }", 0, err) && err.len > 0,
                       "path_rules rejects missing path key");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"a/\", \"exclude\": \"G401\" }, { \"path\": \"b/\", \"exclude\": \"G109,ZZ999\" } ] }", 0, err)
                       && sast_checks::holds(err[..], "ZZ999"),
                       "path_rules rejects unknown rule ID");
    sast_checks::check(!sast::path_rule_excluded("a/x.goose", "G401"),
                       "failed read_config leaves path_rules unchanged");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [ { \"path\": \"a/\", \"path\": \"b/\", \"exclude\": \"G401\" } ] }", 0, err) && err.len > 0,
                       "path_rules rejects duplicate path key");

    err.resize(0, 0);
    sast_checks::check(!cfg_try("{ \"path_rules\": [], \"path_rules\": [] }", 0, err)
                       && sast_checks::holds(err[..], "appears twice"),
                       "path_rules rejects duplicate top-level key");

    sast::path_rules_reset();

    // 4. format_github severity levels and escaping.
    var empty_fs: sast::Finding[>..] = [];
    var gh_empty: u8[>..] = [];
    sast::format_github(empty_fs[..], gh_empty);
    sast_checks::check(gh_empty.len == 0, "format_github of empty findings is empty");

    sast::findings_reset();
    var fs: sast::Finding[>..] = [];
    fs.push(make_finding("S101", sast::SEV_CRITICAL, "src/keys.goose", 10, 5, "an AWS access key ID is in the source"));
    fs.push(make_finding("G101", sast::SEV_HIGH, "src/auth.goose", 20, 3, "a credential may be hardcoded"));
    fs.push(make_finding("G401", sast::SEV_MEDIUM, "src/hash.goose", 30, 9, "a weak hash is in use"));
    fs.push(make_finding("G103", sast::SEV_LOW, "src/ffi.goose", 40, 1, "an extern function calls code outside the type checker"));

    var gh: u8[>..] = [];
    sast::format_github(fs[..], gh);
    var want_gh: u8[>..] = [];
    sast_checks::put(want_gh, "::error file=src/keys.goose,line=10,col=5,title=S101::an AWS access key ID is in the source\n");
    sast_checks::put(want_gh, "::error file=src/auth.goose,line=20,col=3,title=G101::a credential may be hardcoded\n");
    sast_checks::put(want_gh, "::warning file=src/hash.goose,line=30,col=9,title=G401::a weak hash is in use\n");
    sast_checks::put(want_gh, "::notice file=src/ffi.goose,line=40,col=1,title=G103::an extern function calls code outside the type checker\n");
    sast_checks::check(gh[..] == want_gh[..], "format_github emits error/warning/notice lines");

    // Escaping %, \r, \n, :, , in properties and %, \r, \n in message body.
    sast::findings_reset();
    var esc_fs: sast::Finding[>..] = [];
    var weird_path: u8[>..] = [];
    sast_checks::put(weird_path, "C:a,b%c");
    weird_path.push(13);
    weird_path.push(10);
    sast_checks::put(weird_path, "d.goose");
    var weird_msg: u8[>..] = [];
    sast_checks::put(weird_msg, "100% bad: x, y");
    weird_msg.push(13);
    weird_msg.push(10);
    sast_checks::put(weird_msg, "line2");
    esc_fs.push(make_finding("G401", sast::SEV_MEDIUM, weird_path[..], 7, 2, weird_msg[..]));

    var gh_esc: u8[>..] = [];
    sast::format_github(esc_fs[..], gh_esc);
    let want_esc = "::warning file=C%3Aa%2Cb%25c%0D%0Ad.goose,line=7,col=2,title=G401::100%25 bad: x, y%0D%0Aline2\n";
    sast_checks::check(gh_esc[..] == want_esc, "format_github escapes %, CR, LF, : and ,");

    // 5. git_changed ref validation rejects option injection and bad refs.
    var git_out: u8[>..] = [];
    sast_checks::check(!sast::git_changed("--output=evil", git_out),
                       "git_changed rejects leading double-dash ref");
    sast_checks::check(!sast::git_changed("-p", git_out),
                       "git_changed rejects leading dash ref");
    sast_checks::check(!sast::git_changed("HEAD main", git_out),
                       "git_changed rejects whitespace in ref");
    sast_checks::check(!sast::git_changed("HEAD\"x", git_out),
                       "git_changed rejects quote in ref");
    sast_checks::check(!sast::git_changed("HEAD\\x", git_out),
                       "git_changed rejects backslash in ref");
    sast_checks::check(!sast::git_changed("no-such-ref-goose-sast-99999", git_out),
                       "git_changed returns false for unknown git ref");
}
