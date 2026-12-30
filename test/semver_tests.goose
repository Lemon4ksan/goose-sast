// Unit tests for the pure-Goose SemVer 2.0.0 parser and range evaluator.
namespace semver_tests;

import std;
import sast from "..";
import sast_checks;

fn sat(ver: const u8[:], range: const u8[:]) -> bool {
    let v, ok = sast::sv_parse(ver);
    if !ok { return false; }
    return sast::sv_satisfies(v, range);
}

fn cmp_str(a: const u8[:], b: const u8[:]) -> i64 {
    let va, oka = sast::sv_parse(a);
    let vb, okb = sast::sv_parse(b);
    sast_checks::check(oka && okb, "cmp_str inputs must parse");
    return sast::sv_compare(va, vb);
}

fn semver_tests() {
    // 1. Version parsing: valid SemVer 2.0.0 forms and optional leading 'v'.
    let v0, ok0 = sast::sv_parse("0.0.0");
    sast_checks::check(ok0 && v0.major == 0 && v0.minor == 0 && v0.patch == 0
        && v0.pre == "" && v0.build == "", "parse 0.0.0");

    let v1, ok1 = sast::sv_parse("1.2.3");
    sast_checks::check(ok1 && v1.major == 1 && v1.minor == 2 && v1.patch == 3
        && v1.pre == "" && v1.build == "", "parse 1.2.3");

    let v2, ok2 = sast::sv_parse("v10.20.30");
    sast_checks::check(ok2 && v2.major == 10 && v2.minor == 20 && v2.patch == 30,
        "parse leading v");

    let v3, ok3 = sast::sv_parse("v1.2.3-alpha.1+build.42");
    sast_checks::check(ok3 && v3.major == 1 && v3.minor == 2 && v3.patch == 3
        && v3.pre == "alpha.1" && v3.build == "build.42", "parse v + pre + build");

    let v4, ok4 = sast::sv_parse("1.0.0-0.3.7");
    sast_checks::check(ok4 && v4.pre == "0.3.7", "parse numeric prerelease");

    let v5, ok5 = sast::sv_parse("1.0.0-x-y-z.--");
    sast_checks::check(ok5 && v5.pre == "x-y-z.--", "parse hyphenated prerelease");

    let v6, ok6 = sast::sv_parse("1.0.0-01a");
    sast_checks::check(ok6 && v6.pre == "01a", "leading zero allowed in alnum prerelease");

    let v7, ok7 = sast::sv_parse("1.0.0+001.002-alpha");
    sast_checks::check(ok7 && v7.pre == "" && v7.build == "001.002-alpha",
        "build metadata allows leading zeros and hyphens without prerelease");

    let v8, ok8 = sast::sv_parse("9223372036854775807.0.0");
    sast_checks::check(ok8 && v8.major == 9223372036854775807, "parse max i64 major");

    // Parsing and evaluating from dynamic buffer slices (both version and range).
    var dyn_ver: u8[>..] = [];
    sast_checks::put(dyn_ver, "v2.4.6-rc.1+sha.abc");
    let vd, okd = sast::sv_parse(dyn_ver[..]);
    sast_checks::check(okd && vd.major == 2 && vd.minor == 4 && vd.patch == 6
        && vd.pre == "rc.1" && vd.build == "sha.abc", "parse dynamic buffer");
    var dyn_rng: u8[>..] = [];
    sast_checks::put(dyn_rng, ">=2.4.6-rc.0, <3.0.0");
    var dyn_norm: u8[>..] = [];
    sast_checks::check(sast::sv_valid_range(dyn_norm, dyn_rng[..])
        && dyn_norm[..] == ">=2.4.6-rc.0 <3.0.0", "validate dynamic range buffer");
    sast_checks::check(sast::sv_satisfies(vd, dyn_rng[..]),
        "satisfies with dynamic version and dynamic range");
    sast_checks::check(sast::range_hits(dyn_ver[..], dyn_rng[..]),
        "range_hits with dynamic version and dynamic range");

    // 2. Version parsing: invalid inputs.
    let _, b1 = sast::sv_parse("");
    sast_checks::check(!b1, "reject empty version");
    let _, b2 = sast::sv_parse("v");
    sast_checks::check(!b2, "reject bare v");
    let _, b3 = sast::sv_parse("vv1.2.3");
    sast_checks::check(!b3, "reject double v");
    let _, b4 = sast::sv_parse("V1.2.3");
    sast_checks::check(!b4, "reject uppercase V");
    let _, b5 = sast::sv_parse("1");
    sast_checks::check(!b5, "reject major only");
    let _, b6 = sast::sv_parse("1.2");
    sast_checks::check(!b6, "reject major.minor only");
    let _, b7 = sast::sv_parse("1.2.3.4");
    sast_checks::check(!b7, "reject four components");
    let _, b8 = sast::sv_parse("01.2.3");
    sast_checks::check(!b8, "reject leading zero in major");
    let _, b9 = sast::sv_parse("1.02.3");
    sast_checks::check(!b9, "reject leading zero in minor");
    let _, b10 = sast::sv_parse("1.2.03");
    sast_checks::check(!b10, "reject leading zero in patch");
    let _, b11 = sast::sv_parse("1.2.3-01");
    sast_checks::check(!b11, "reject leading zero in numeric prerelease");
    let _, b12 = sast::sv_parse("1.2.3-alpha.01");
    sast_checks::check(!b12, "reject leading zero in second numeric prerelease");
    let _, b13 = sast::sv_parse("1.2.3-");
    sast_checks::check(!b13, "reject empty prerelease");
    let _, b14 = sast::sv_parse("1.2.3+");
    sast_checks::check(!b14, "reject empty build");
    let _, b15 = sast::sv_parse("1.2.3-alpha.");
    sast_checks::check(!b15, "reject trailing dot in prerelease");
    let _, b16 = sast::sv_parse("1.2.3-.alpha");
    sast_checks::check(!b16, "reject leading dot in prerelease");
    let _, b17 = sast::sv_parse("1.2.3-alpha..1");
    sast_checks::check(!b17, "reject empty prerelease segment");
    let _, b18 = sast::sv_parse("1.2.3+build.");
    sast_checks::check(!b18, "reject trailing dot in build");
    let _, b19 = sast::sv_parse("1.2.3+.build");
    sast_checks::check(!b19, "reject leading dot in build");
    let _, b20 = sast::sv_parse("1.2.3+a+b");
    sast_checks::check(!b20, "reject second plus in build");
    let _, b21 = sast::sv_parse("1.2.3-alpha_1");
    sast_checks::check(!b21, "reject underscore in prerelease");
    let _, b22 = sast::sv_parse("1.2.3+build_1");
    sast_checks::check(!b22, "reject underscore in build");
    let _, b23 = sast::sv_parse(" 1.2.3");
    sast_checks::check(!b23, "reject leading space");
    let _, b24 = sast::sv_parse("1.2.3 ");
    sast_checks::check(!b24, "reject trailing space");
    let _, b25 = sast::sv_parse("main");
    sast_checks::check(!b25, "reject branch name");
    let _, b26 = sast::sv_parse("abc1234");
    sast_checks::check(!b26, "reject commit hash");
    let _, b27 = sast::sv_parse("9223372036854775808.0.0");
    sast_checks::check(!b27, "reject i64 overflow in major");

    // 3. SemVer 2.0.0 Section 11 precedence and prerelease ordering.
    sast_checks::check(cmp_str("1.0.0-alpha", "1.0.0-alpha.1") < 0, "alpha < alpha.1");
    sast_checks::check(cmp_str("1.0.0-alpha.1", "1.0.0-alpha.beta") < 0, "alpha.1 < alpha.beta");
    sast_checks::check(cmp_str("1.0.0-alpha.beta", "1.0.0-beta") < 0, "alpha.beta < beta");
    sast_checks::check(cmp_str("1.0.0-beta", "1.0.0-beta.2") < 0, "beta < beta.2");
    sast_checks::check(cmp_str("1.0.0-beta.2", "1.0.0-beta.11") < 0, "beta.2 < beta.11");
    sast_checks::check(cmp_str("1.0.0-beta.11", "1.0.0-rc.1") < 0, "beta.11 < rc.1");
    sast_checks::check(cmp_str("1.0.0-rc.1", "1.0.0") < 0, "rc.1 < release");
    sast_checks::check(cmp_str("1.0.0", "1.0.0-rc.1") > 0, "release > rc.1");
    sast_checks::check(cmp_str("1.0.0-1", "1.0.0-alpha") < 0, "numeric < non-numeric");
    sast_checks::check(cmp_str("1.0.0-999999999999999999999", "1.0.0-1000000000000000000000") < 0,
        "huge numeric prerelease compares without overflow");
    sast_checks::check(cmp_str("1.0.0+build.1", "1.0.0+build.2") == 0,
        "build metadata ignored for precedence");
    sast_checks::check(cmp_str("1.0.0-alpha+001", "1.0.0-alpha+002") == 0,
        "build metadata ignored with prerelease");
    sast_checks::check(cmp_str("1.2.3", "v1.2.3") == 0, "leading v equal to bare");

    // 4. Primitive comparator ops: <, <=, >, >=, =, bare, spaces, leading v.
    sast_checks::check(sat("1.2.3", "1.2.3"), "bare exact match");
    sast_checks::check(!sat("1.2.4", "1.2.3"), "bare exact mismatch");
    sast_checks::check(sat("1.2.3", "=1.2.3"), "= exact match");
    sast_checks::check(sat("v1.2.3", "= v1.2.3"), "= with space and v");
    sast_checks::check(sat("1.2.3+meta", "=1.2.3"), "= ignores build metadata");
    sast_checks::check(sat("1.2.2", "<1.2.3"), "< below");
    sast_checks::check(!sat("1.2.3", "<1.2.3"), "< equal");
    sast_checks::check(sat("1.2.3", "<=1.2.3"), "<= equal");
    sast_checks::check(sat("1.2.2", "<= 1.2.3"), "<= with space");
    sast_checks::check(!sat("1.2.4", "<=1.2.3"), "<= above");
    sast_checks::check(sat("1.2.4", ">1.2.3"), "> above");
    sast_checks::check(!sat("1.2.3", ">1.2.3"), "> equal");
    sast_checks::check(sat("1.2.3", ">=1.2.3"), ">= equal");
    sast_checks::check(sat("1.2.4", ">= 1.2.3"), ">= with space");
    sast_checks::check(!sat("1.2.2", ">=1.2.3"), ">= below");

    // Partial versions with primitive comparators.
    sast_checks::check(sat("1.0.0", "1") && sat("1.9.9", "1") && !sat("2.0.0", "1"),
        "bare major range");
    sast_checks::check(sat("1.2.0", "1.2") && sat("1.2.9", "1.2") && !sat("1.3.0", "1.2"),
        "bare major.minor range");
    sast_checks::check(sat("1.2.0", ">=1.2") && !sat("1.1.9", ">=1.2"), ">= partial");
    sast_checks::check(sat("1.1.9", "<1.2") && !sat("1.2.0", "<1.2"), "< partial");
    sast_checks::check(sat("1.2.9", "<=1.2") && !sat("1.3.0", "<=1.2"), "<= partial");
    sast_checks::check(sat("1.3.0", ">1.2") && !sat("1.2.9", ">1.2"), "> partial minor");
    sast_checks::check(sat("2.0.0", ">1") && !sat("1.9.9", ">1"), "> partial major");

    // 5. Caret ranges (^).
    sast_checks::check(sat("1.2.3", "^1.2.3"), "^1.2.3 lower bound");
    sast_checks::check(sat("1.9.9", "^1.2.3"), "^1.2.3 minor/patch bump");
    sast_checks::check(!sat("1.2.2", "^1.2.3"), "^1.2.3 below");
    sast_checks::check(!sat("2.0.0", "^1.2.3"), "^1.2.3 upper bound");
    sast_checks::check(!sat("2.0.0-alpha.1", "^1.2.3"), "^1.2.3 excludes next major prerelease");
    sast_checks::check(sat("0.2.3", "^0.2.3") && sat("0.2.9", "^0.2.3"), "^0.2.3 patch bump");
    sast_checks::check(!sat("0.3.0", "^0.2.3") && !sat("0.2.2", "^0.2.3"), "^0.2.3 bounds");
    sast_checks::check(sat("0.0.3", "^0.0.3"), "^0.0.3 exact");
    sast_checks::check(!sat("0.0.4", "^0.0.3") && !sat("0.0.2", "^0.0.3"), "^0.0.3 excludes neighbors");
    sast_checks::check(sat("0.0.0", "^0.0.0") && !sat("0.0.1", "^0.0.0"), "^0.0.0 exact");
    sast_checks::check(sat("1.2.0", "^1.2") && sat("1.9.0", "^1.2") && !sat("2.0.0", "^1.2"), "^1.2");
    sast_checks::check(sat("0.2.0", "^0.2") && sat("0.2.5", "^0.2") && !sat("0.3.0", "^0.2"), "^0.2");
    sast_checks::check(sat("0.0.0", "^0.0") && sat("0.0.5", "^0.0") && !sat("0.1.0", "^0.0"), "^0.0");
    sast_checks::check(sat("0.0.0", "^0") && sat("0.9.9", "^0") && !sat("1.0.0", "^0"), "^0");
    sast_checks::check(sat("1.2.5", "^ v1.2.3"), "^ with space and v");

    // 6. Tilde ranges (~).
    sast_checks::check(sat("1.2.3", "~1.2.3") && sat("1.2.9", "~1.2.3"), "~1.2.3 patch bump");
    sast_checks::check(!sat("1.2.2", "~1.2.3") && !sat("1.3.0", "~1.2.3"), "~1.2.3 bounds");
    sast_checks::check(!sat("1.3.0-alpha.1", "~1.2.3"), "~1.2.3 excludes next minor prerelease");
    sast_checks::check(sat("0.2.3", "~0.2.3") && sat("0.2.9", "~0.2.3") && !sat("0.3.0", "~0.2.3"), "~0.2.3");
    sast_checks::check(sat("0.0.3", "~0.0.3") && sat("0.0.9", "~0.0.3") && !sat("0.1.0", "~0.0.3"), "~0.0.3");
    sast_checks::check(sat("1.2.0", "~1.2") && sat("1.2.7", "~1.2") && !sat("1.3.0", "~1.2"), "~1.2");
    sast_checks::check(sat("1.0.0", "~1") && sat("1.9.9", "~1") && !sat("2.0.0", "~1"), "~1");
    sast_checks::check(sat("1.2.4", "~ v1.2.3"), "~ with space and v");

    // 7. Wildcards (*, x, X).
    sast_checks::check(sat("0.0.0", "*") && sat("9.8.7", "*"), "* matches stable versions");
    sast_checks::check(sat("1.2.3", "x") && sat("1.2.3", "X") && sat("1.2.3", "*.*.*"), "x/X/*.*.*");
    sast_checks::check(sat("1.0.0", "1.*") && sat("1.9.9", "1.x") && !sat("2.0.0", "1.X"), "1.* / 1.x / 1.X");
    sast_checks::check(sat("1.2.0", "1.2.*") && sat("1.2.9", "1.2.x") && !sat("1.3.0", "1.2.X"), "1.2.* / x / X");

    // 8. Prerelease range gating (SemVer / Cargo / npm behavior).
    sast_checks::check(!sat("1.2.3-alpha.1", "*"), "* excludes prereleases");
    sast_checks::check(!sat("1.2.3-alpha.1", ">=1.0.0"), ">=1.0.0 excludes prereleases");
    sast_checks::check(!sat("0.2.0-rc.1", ">=0.1.0, <0.2.0"), "<0.2.0 excludes 0.2.0 prerelease");
    sast_checks::check(sat("1.2.3-beta.4", "^1.2.3-beta.2"), "^ prerelease same tuple match");
    sast_checks::check(!sat("1.2.3-beta.1", "^1.2.3-beta.2"), "^ prerelease below bound");
    sast_checks::check(!sat("1.2.4-beta.1", "^1.2.3-beta.2"), "^ prerelease different tuple excluded");
    sast_checks::check(sat("1.2.3", "^1.2.3-beta.2") && sat("1.2.4", "^1.2.3-beta.2"),
        "^ prerelease allows subsequent stable releases");
    sast_checks::check(sat("1.2.3-alpha.2", ">=1.2.3-alpha.1 <2.0.0"),
        "comparator set with matching tuple prerelease");
    sast_checks::check(!sat("1.2.4-alpha.1", ">=1.2.3-alpha.1 <2.0.0"),
        "comparator set rejects other tuple prerelease");
    sast_checks::check(sat("1.2.3-alpha.1", "=1.2.3-alpha.1"), "exact prerelease match");
    sast_checks::check(sat("1.2.3-alpha.1", "~1.2.3-alpha.0") && !sat("1.2.4-alpha.1", "~1.2.3-alpha.0"),
        "tilde prerelease gating");

    // 9. Comma/space AND and || OR, plus sv_valid_range normalization.
    sast_checks::check(sat("1.5.0", ">=1.0.0 <2.0.0"), "space AND match");
    sast_checks::check(!sat("2.0.0", ">=1.0.0 <2.0.0"), "space AND upper reject");
    sast_checks::check(sat("1.5.0", ">=1.0.0, <2.0.0"), "comma+space AND match");
    sast_checks::check(sat("1.5.0", ">=1.0.0,<2.0.0"), "tight comma AND match");
    sast_checks::check(sat("0.1.5", ">=0.1.0, <0.2.0 || >=1.0.0, <1.0.3"), "OR first branch");
    sast_checks::check(sat("1.0.2", ">=0.1.0, <0.2.0 || >=1.0.0, <1.0.3"), "OR second branch");
    sast_checks::check(!sat("0.5.0", ">=0.1.0, <0.2.0 || >=1.0.0, <1.0.3"), "OR gap");
    sast_checks::check(sat("2.0.0", "1.0.0||2.0.0||3.0.0"), "tight || OR");

    var norm: u8[>..] = [];
    sast_checks::check(sast::sv_valid_range(norm, "  >= 0.1.0 , < 0.2.0 || ^v1.2.3 "),
        "valid complex range");
    sast_checks::check(norm[..] == ">=0.1.0 <0.2.0 || ^1.2.3", "normalized complex range");
    var norm2: u8[>..] = [];
    sast_checks::check(sast::sv_valid_range(norm2, norm[..]) && norm2[..] == norm[..],
        "normalization is idempotent");

    // 10. Invalid ranges (sv_valid_range must reject and keep out_norm untouched; sv_satisfies must return false).
    var keep: u8[>..] = [];
    sast_checks::put(keep, "keep");
    sast_checks::check(!sast::sv_valid_range(keep, ">=1.0.0 || bogus"),
        "invalid second OR branch fails");
    sast_checks::check(keep[..] == "keep", "sv_valid_range rolls back out_norm on failure");
    sast_checks::check(!sat("1.5.0", ">=1.0.0 || bogus"),
        "sv_satisfies does not short-circuit past invalid OR branch");

    let bad_ranges: const u8[:][30] = [
        "", "   ", ",", "||", "|| >=1.0.0", ">=1.0.0 ||", ">=1.0.0 || || <2.0.0",
        ">=1.0.0 | <2.0.0", ">=1.0.0 ||| <2.0.0", ", >=1.0.0", ">=1.0.0,",
        ">=1.0.0,, <2.0.0", ">=1.0.0, || <2.0.0", ">=1.0.0 || , <2.0.0",
        ">=", "<", "^", "~", "=", "==1.0.0", "!=1.0.0", "~>1.0.0", "> = 1.0.0",
        ">=1.0.0<2.0.0", "*.1.0", "1.*.0", "1.", "v*", "<*", "1.2-alpha",
    ];
    var bi: i64 = 0;
    while bi < bad_ranges.len {
        var tmp: u8[>..] = [];
        sast_checks::check(!sast::sv_valid_range(tmp, bad_ranges[bi]), bad_ranges[bi]);
        sast_checks::check(!sat("1.0.0", bad_ranges[bi]), bad_ranges[bi]);
        bi = bi + 1;
    }
    sast_checks::check(!sast::semver_ok(">=01.0.0"), "leading zero in range rejected");
    sast_checks::check(!sast::semver_ok(">=1.0.0\n<2.0.0"), "newline in range rejected");

    // 11. RustSec advisory and policy range cases (via advise.goose semver_ok & range_hits).
    sast_checks::check(sast::semver_ok(">=0.1.0, <0.2.0"), "RustSec comma range valid");
    sast_checks::check(sast::semver_ok("<1.2.0"), "RustSec <1.2.0 valid");
    sast_checks::check(sast::semver_ok(">=1.0.0, <1.1.4"), "RustSec >=1.0.0, <1.1.4 valid");
    sast_checks::check(sast::semver_ok(">=1.0.0, <1.0.3"), "RustSec >=1.0.0, <1.0.3 valid");
    sast_checks::check(sast::semver_ok("<1.0.0"), "RustSec <1.0.0 valid");
    sast_checks::check(sast::semver_ok("<2.0.0"), "RustSec <2.0.0 valid");
    sast_checks::check(sast::semver_ok(">=0.3.0"), "policy >=0.3.0 valid");

    // test/deps/advisories.json & examples/advisories/several.json + root-*.goose pins.
    sast_checks::check(sast::range_hits("v0.1.1", ">=0.1.0, <0.2.0"), "RSEC-2021-0001 hits v0.1.1");
    sast_checks::check(sast::range_hits("v0.1.5", ">=0.1.0, <0.2.0"), "RSEC-2024-0001 hits v0.1.5");
    sast_checks::check(!sast::range_hits("v0.2.0", ">=0.1.0, <0.2.0"), "RSEC-2024-0001 misses patched v0.2.0");
    sast_checks::check(sast::range_hits("v0.9.0", "<1.0.0"), "RSEC-2024-0002 hits v0.9.0");
    sast_checks::check(!sast::range_hits("v1.0.0", "<1.0.0"), "RSEC-2024-0002 misses patched v1.0.0");
    sast_checks::check(sast::range_hits("v1.0.1", ">=1.0.0, <1.0.3"), "RSEC-2024-0003 hits v1.0.1");
    sast_checks::check(!sast::range_hits("v1.0.3", ">=1.0.0, <1.0.3"), "RSEC-2024-0003 misses patched v1.0.3");
    sast_checks::check(!sast::range_hits("v2.3.0", "<2.0.0"), "RSEC-2024-0004 misses v2.3.0");
    sast_checks::check(sast::range_hits("v0.3.1", ">=0.3.0"), "strict policy deny_versions hits v0.3.1");
    sast_checks::check(sast::range_hits("v1.1.3", ">=1.0.0, <1.1.4"), "bare-list hits v1.1.3");
    sast_checks::check(!sast::range_hits("v1.1.4", ">=1.0.0, <1.1.4"), "bare-list misses v1.1.4");
    sast_checks::check(!sast::range_hits("main", ">=0.1.0, <0.2.0"), "branch pin never hits");
    sast_checks::check(!sast::range_hits("abc1234", "*"), "commit pin never hits");
    sast_checks::check(!sast::range_hits("", "*"), "empty pin never hits");

    // End-to-end RustSec JSON advisory parsing + global adv_range slice evaluation.
    var adv_err: u8[>..] = [];
    let adv_json = "{\"advisories\":[{\"id\":\"RSEC-2024-0001\",\"package\":\"url\",\"title\":\"bad\",\"severity\":\"high\",\"versions\":\">=0.1.0, <0.2.0\",\"patched\":\"0.2.0\"}]}";
    sast_checks::check(sast::read_advisories(adv_json, adv_err), "read RustSec advisory JSON");
    sast_checks::check(sast::adv_count() == 1, "one advisory loaded");
    sast_checks::check(sast::semver_ok(sast::adv_range(0)), "adv_range is valid semver range");
    sast_checks::check(sast::range_hits("v0.1.5", sast::adv_range(0)), "adv_range hits v0.1.5");
    sast_checks::check(!sast::range_hits("v0.2.0", sast::adv_range(0)), "adv_range misses v0.2.0");
    sast::adv_reset();
}
