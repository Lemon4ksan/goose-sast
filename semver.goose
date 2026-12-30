// SemVer 2.0.0 parser and range evaluator.
//
// Supports full SemVer 2.0.0 versions with an optional leading 'v',
// prerelease precedence, build metadata, comparators (<, <=, >, >=, =,
// ^, ~, *, x/X wildcards, partial versions), comma/space AND, and || OR.
namespace sast;

const SV_MAX_I64: i64 = 9223372036854775807;

// Comparator operators.
const SV_OP_EQ: i64 = 0;
const SV_OP_LT: i64 = 1;
const SV_OP_LE: i64 = 2;
const SV_OP_GT: i64 = 3;
const SV_OP_GE: i64 = 4;
const SV_OP_CARET: i64 = 5;
const SV_OP_TILDE: i64 = 6;

// Evaluation modes for sv_eval_range.
const SV_MODE_VALIDATE: i64 = 0;
const SV_MODE_EVAL: i64 = 1;

// SemVer holds a parsed Semantic Versioning 2.0.0 version.
// pre and build slice the input text; an empty slice means absent.
struct SemVer {
    major: i64,
    minor: i64,
    patch: i64,
    pre: const u8[:],
    build: const u8[:],
}

// SvComp holds one parsed comparator token.
// prec: 0 = *, 1 = major, 2 = major.minor, 3 = major.minor.patch.
struct SvComp {
    op: i64,
    prec: i64,
    ver: SemVer,
    norm_ver: const u8[:],
}

fn sv_empty_of(s: const u8[:]) -> SemVer {
    return SemVer { major: 0, minor: 0, patch: 0, pre: s[0..0], build: s[0..0] };
}

fn sv_is_digit(b: u8) -> bool {
    return b >= 48 && b <= 57;
}

fn sv_is_ident_char(b: u8) -> bool {
    return (b >= 48 && b <= 57) || (b >= 65 && b <= 90)
        || (b >= 97 && b <= 122) || b == 45;
}

fn sv_is_space(b: u8) -> bool {
    return b == 32 || b == 9;
}

fn sv_is_wild(b: u8) -> bool {
    return b == 42 || b == 120 || b == 88;
}

fn sv_is_delim(b: u8) -> bool {
    return sv_is_space(b) || b == 44 || b == 124;
}

fn sv_put(out: u8[>..]&, s: const u8[:]) {
    for b in s { out.push(b); }
}

fn sv_cmp_bytes(a: const u8[:], b: const u8[:]) -> i64 {
    var i: i64 = 0;
    while i < a.len && i < b.len {
        if a[i] < b[i] { return -1; }
        if a[i] > b[i] { return 1; }
        i = i + 1;
    }
    if a.len < b.len { return -1; }
    if a.len > b.len { return 1; }
    return 0;
}

fn sv_all_digits(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for b in s {
        if !sv_is_digit(b) { return false; }
    }
    return true;
}

// sv_parse_num reads a SemVer numeric identifier (no leading zeros).
fn sv_parse_num(s: const u8[:], pos: i64&) -> i64, bool {
    if pos >= s.len || !sv_is_digit(s[pos]) { return 0, false; }
    if s[pos] == 48 {
        if pos + 1 < s.len && sv_is_digit(s[pos + 1]) { return 0, false; }
        pos = pos + 1;
        return 0, true;
    }
    var val: i64 = 0;
    while pos < s.len && sv_is_digit(s[pos]) {
        let d: i64 = s[pos] - 48;
        if val > (SV_MAX_I64 - d) / 10 { return 0, false; }
        val = val * 10 + d;
        pos = pos + 1;
    }
    return val, true;
}

// sv_parse_ident_list reads dot-separated prerelease or build identifiers.
fn sv_parse_ident_list(s: const u8[:], pos: i64&,
                       no_leading_zero_num: bool) -> const u8[:], bool {
    let start = pos;
    while true {
        let id_start = pos;
        var all_digits = true;
        while pos < s.len && sv_is_ident_char(s[pos]) {
            if !sv_is_digit(s[pos]) { all_digits = false; }
            pos = pos + 1;
        }
        let id_len = pos - id_start;
        if id_len == 0 { return s[0..0], false; }
        if no_leading_zero_num && all_digits && id_len > 1 && s[id_start] == 48 {
            return s[0..0], false;
        }
        if pos < s.len && s[pos] == 46 {
            pos = pos + 1;
        } else {
            break;
        }
    }
    return s[start..pos], true;
}

// sv_parse parses a SemVer 2.0.0 version string with an optional leading 'v'.
fn sv_parse(text: const u8[:]) -> SemVer, bool {
    let empty = sv_empty_of(text);
    if text.len == 0 { return empty, false; }
    var pos: i64 = 0;
    if text[0] == 118 { pos = 1; }
    let maj, ok1 = sv_parse_num(text, pos);
    if !ok1 { return empty, false; }
    if pos >= text.len || text[pos] != 46 { return empty, false; }
    pos = pos + 1;
    let min_v, ok2 = sv_parse_num(text, pos);
    if !ok2 { return empty, false; }
    if pos >= text.len || text[pos] != 46 { return empty, false; }
    pos = pos + 1;
    let pat, ok3 = sv_parse_num(text, pos);
    if !ok3 { return empty, false; }
    var pre: const u8[:] = text[0..0];
    if pos < text.len && text[pos] == 45 {
        pos = pos + 1;
        let p, okp = sv_parse_ident_list(text, pos, true);
        if !okp { return empty, false; }
        pre = p;
    }
    var build: const u8[:] = text[0..0];
    if pos < text.len && text[pos] == 43 {
        pos = pos + 1;
        let b, okb = sv_parse_ident_list(text, pos, false);
        if !okb { return empty, false; }
        build = b;
    }
    if pos != text.len { return empty, false; }
    return SemVer { major: maj, minor: min_v, patch: pat, pre: pre, build: build }, true;
}

// sv_compare_pre compares two non-empty SemVer 2.0.0 prerelease strings.
fn sv_compare_pre(a: const u8[:], b: const u8[:]) -> i64 {
    var ia: i64 = 0;
    var ib: i64 = 0;
    while ia < a.len && ib < b.len {
        var ea = ia;
        while ea < a.len && a[ea] != 46 { ea = ea + 1; }
        var eb = ib;
        while eb < b.len && b[eb] != 46 { eb = eb + 1; }
        let sa = a[ia..ea];
        let sb = b[ib..eb];
        let da = sv_all_digits(sa);
        let db = sv_all_digits(sb);
        if da && db {
            if sa.len < sb.len { return -1; }
            if sa.len > sb.len { return 1; }
            let c = sv_cmp_bytes(sa, sb);
            if c != 0 { return c; }
        } else if da && !db {
            return -1;
        } else if !da && db {
            return 1;
        } else {
            let c = sv_cmp_bytes(sa, sb);
            if c != 0 { return c; }
        }
        if ea >= a.len && eb >= b.len { return 0; }
        if ea >= a.len { return -1; }
        if eb >= b.len { return 1; }
        ia = ea + 1;
        ib = eb + 1;
    }
    return 0;
}

// sv_compare compares two SemVer values per SemVer 2.0.0 precedence rules.
// Build metadata is ignored.
fn sv_compare(a: SemVer, b: SemVer) -> i64 {
    if a.major != b.major {
        if a.major < b.major { return -1; }
        return 1;
    }
    if a.minor != b.minor {
        if a.minor < b.minor { return -1; }
        return 1;
    }
    if a.patch != b.patch {
        if a.patch < b.patch { return -1; }
        return 1;
    }
    if a.pre.len == 0 && b.pre.len == 0 { return 0; }
    if a.pre.len == 0 { return 1; }
    if b.pre.len == 0 { return -1; }
    return sv_compare_pre(a.pre, b.pre);
}

fn sv_below_tuple(v: SemVer, maj: i64, min_v: i64, pat: i64) -> bool {
    if v.major != maj { return v.major < maj; }
    if v.minor != min_v { return v.minor < min_v; }
    return v.patch < pat;
}

fn sv_op_text(op: i64) -> const u8[:] {
    if op == SV_OP_LT { return "<"; }
    if op == SV_OP_LE { return "<="; }
    if op == SV_OP_GT { return ">"; }
    if op == SV_OP_GE { return ">="; }
    if op == SV_OP_CARET { return "^"; }
    if op == SV_OP_TILDE { return "~"; }
    return "";
}

fn sv_skip_spaces(s: const u8[:], pos: i64&) {
    while pos < s.len && sv_is_space(s[pos]) { pos = pos + 1; }
}

// sv_parse_comp parses one range comparator starting at pos.
fn sv_parse_comp(s: const u8[:], pos: i64&) -> SvComp, bool {
    let empty_c = SvComp {
        op: SV_OP_EQ, prec: 0, ver: sv_empty_of(s), norm_ver: s[0..0],
    };
    if pos >= s.len { return empty_c, false; }
    var op = SV_OP_EQ;
    var op_explicit = false;
    let b0 = s[pos];
    if b0 == 60 {
        if pos + 1 < s.len && s[pos + 1] == 61 {
            op = SV_OP_LE; pos = pos + 2;
        } else {
            op = SV_OP_LT; pos = pos + 1;
        }
        op_explicit = true;
    } else if b0 == 62 {
        if pos + 1 < s.len && s[pos + 1] == 61 {
            op = SV_OP_GE; pos = pos + 2;
        } else {
            op = SV_OP_GT; pos = pos + 1;
        }
        op_explicit = true;
    } else if b0 == 61 {
        op = SV_OP_EQ; pos = pos + 1; op_explicit = true;
    } else if b0 == 94 {
        op = SV_OP_CARET; pos = pos + 1; op_explicit = true;
    } else if b0 == 126 {
        op = SV_OP_TILDE; pos = pos + 1; op_explicit = true;
    }
    if op_explicit { sv_skip_spaces(s, pos); }
    if pos >= s.len { return empty_c, false; }

    // Optional leading 'v' before a numeric major version.
    if s[pos] == 118 && pos + 1 < s.len && sv_is_digit(s[pos + 1]) {
        pos = pos + 1;
    }
    let ver_start = pos;
    var maj: i64 = 0;
    var min_v: i64 = 0;
    var pat: i64 = 0;
    var prec: i64 = 0;
    var pre: const u8[:] = s[0..0];
    var build: const u8[:] = s[0..0];

    if sv_is_wild(s[pos]) {
        if op != SV_OP_EQ { return empty_c, false; }
        pos = pos + 1;
        var wdots: i64 = 0;
        while wdots < 2 && pos < s.len && s[pos] == 46 {
            pos = pos + 1;
            if pos >= s.len || !sv_is_wild(s[pos]) { return empty_c, false; }
            pos = pos + 1;
            wdots = wdots + 1;
        }
        prec = 0;
    } else {
        let m1, ok1 = sv_parse_num(s, pos);
        if !ok1 { return empty_c, false; }
        maj = m1;
        prec = 1;
        if pos < s.len && s[pos] == 46 {
            pos = pos + 1;
            if pos >= s.len { return empty_c, false; }
            if sv_is_wild(s[pos]) {
                pos = pos + 1;
                if pos < s.len && s[pos] == 46 {
                    pos = pos + 1;
                    if pos >= s.len || !sv_is_wild(s[pos]) { return empty_c, false; }
                    pos = pos + 1;
                }
            } else {
                let m2, ok2 = sv_parse_num(s, pos);
                if !ok2 { return empty_c, false; }
                min_v = m2;
                prec = 2;
                if pos < s.len && s[pos] == 46 {
                    pos = pos + 1;
                    if pos >= s.len { return empty_c, false; }
                    if sv_is_wild(s[pos]) {
                        pos = pos + 1;
                    } else {
                        let m3, ok3 = sv_parse_num(s, pos);
                        if !ok3 { return empty_c, false; }
                        pat = m3;
                        prec = 3;
                        if pos < s.len && s[pos] == 45 {
                            pos = pos + 1;
                            let p, okp = sv_parse_ident_list(s, pos, true);
                            if !okp { return empty_c, false; }
                            pre = p;
                        }
                        if pos < s.len && s[pos] == 43 {
                            pos = pos + 1;
                            let b, okb = sv_parse_ident_list(s, pos, false);
                            if !okb { return empty_c, false; }
                            build = b;
                        }
                    }
                }
            }
        }
    }
    if pos < s.len && !sv_is_delim(s[pos]) { return empty_c, false; }
    let v = SemVer { major: maj, minor: min_v, patch: pat, pre: pre, build: build };
    return SvComp { op: op, prec: prec, ver: v, norm_ver: s[ver_start..pos] }, true;
}

// sv_comp_matches tests one comparator against version v (excluding the
// comparator-set prerelease opt-in check, which runs per AND-set).
fn sv_comp_matches(v: SemVer, c: SvComp) -> bool {
    if c.op == SV_OP_EQ {
        if c.prec == 0 { return true; }
        if c.prec == 1 { return v.major == c.ver.major && sv_compare(v, c.ver) >= 0; }
        if c.prec == 2 {
            return v.major == c.ver.major && v.minor == c.ver.minor
                && sv_compare(v, c.ver) >= 0;
        }
        return sv_compare(v, c.ver) == 0;
    }
    if c.op == SV_OP_LT {
        if c.prec == 3 { return sv_compare(v, c.ver) < 0; }
        if c.prec == 2 { return sv_below_tuple(v, c.ver.major, c.ver.minor, 0); }
        return sv_below_tuple(v, c.ver.major, 0, 0);
    }
    if c.op == SV_OP_LE {
        if c.prec == 3 { return sv_compare(v, c.ver) <= 0; }
        if c.prec == 2 {
            return v.major < c.ver.major
                || (v.major == c.ver.major && v.minor <= c.ver.minor);
        }
        return v.major <= c.ver.major;
    }
    if c.op == SV_OP_GT {
        if c.prec == 3 { return sv_compare(v, c.ver) > 0; }
        if c.prec == 2 {
            if c.ver.minor == SV_MAX_I64 { return v.major > c.ver.major; }
            let lo = SemVer {
                major: c.ver.major, minor: c.ver.minor + 1, patch: 0, pre: "", build: "",
            };
            return sv_compare(v, lo) >= 0;
        }
        if c.ver.major == SV_MAX_I64 { return false; }
        let lo = SemVer {
            major: c.ver.major + 1, minor: 0, patch: 0, pre: "", build: "",
        };
        return sv_compare(v, lo) >= 0;
    }
    if c.op == SV_OP_GE {
        return sv_compare(v, c.ver) >= 0;
    }
    if c.op == SV_OP_CARET {
        if sv_compare(v, c.ver) < 0 { return false; }
        if c.prec == 1 { return v.major == c.ver.major; }
        if c.prec == 2 {
            if c.ver.major > 0 { return v.major == c.ver.major; }
            return v.major == 0 && v.minor == c.ver.minor;
        }
        if c.ver.major > 0 { return v.major == c.ver.major; }
        if c.ver.minor > 0 { return v.major == 0 && v.minor == c.ver.minor; }
        return v.major == 0 && v.minor == 0 && v.patch == c.ver.patch;
    }
    if c.op == SV_OP_TILDE {
        if sv_compare(v, c.ver) < 0 { return false; }
        if c.prec == 1 { return v.major == c.ver.major; }
        return v.major == c.ver.major && v.minor == c.ver.minor;
    }
    return false;
}

// sv_eval_range parses the full range, validating every OR-branch and
// comparator. In SV_MODE_VALIDATE it writes the normalized range to out_norm;
// in SV_MODE_EVAL it evaluates whether v satisfies any OR-branch.
fn sv_eval_range(range: const u8[:], mode: i64, v: SemVer,
                 out_norm: u8[>..]&) -> bool, bool {
    let saved = out_norm.len;
    var pos: i64 = 0;
    var branches: i64 = 0;
    var any_match = false;
    while true {
        if branches > 0 && mode == SV_MODE_VALIDATE {
            sv_put(out_norm, " || ");
        }
        var comps: i64 = 0;
        var branch_ok = true;
        var pre_ok = v.pre.len == 0;
        while true {
            sv_skip_spaces(range, pos);
            if pos >= range.len || range[pos] == 124 {
                if comps == 0 {
                    out_norm.resize(saved, 0);
                    return false, false;
                }
                break;
            }
            let comp, ok = sv_parse_comp(range, pos);
            if !ok {
                out_norm.resize(saved, 0);
                return false, false;
            }
            if mode == SV_MODE_VALIDATE {
                if comps > 0 { out_norm.push(32); }
                sv_put(out_norm, sv_op_text(comp.op));
                sv_put(out_norm, comp.norm_ver);
            } else {
                if branch_ok && !sv_comp_matches(v, comp) { branch_ok = false; }
                if comp.ver.pre.len > 0 && comp.ver.major == v.major
                    && comp.ver.minor == v.minor && comp.ver.patch == v.patch {
                    pre_ok = true;
                }
            }
            comps = comps + 1;
            sv_skip_spaces(range, pos);
            if pos >= range.len || range[pos] == 124 { break; }
            if range[pos] == 44 {
                pos = pos + 1;
                sv_skip_spaces(range, pos);
                if pos >= range.len || range[pos] == 124 || range[pos] == 44 {
                    out_norm.resize(saved, 0);
                    return false, false;
                }
            }
        }
        if mode == SV_MODE_EVAL && branch_ok && pre_ok { any_match = true; }
        branches = branches + 1;
        if pos >= range.len { break; }
        if pos + 1 >= range.len || range[pos] != 124 || range[pos + 1] != 124 {
            out_norm.resize(saved, 0);
            return false, false;
        }
        pos = pos + 2;
    }
    return true, any_match;
}

// sv_valid_range validates range and writes its normalized form into out_norm.
fn sv_valid_range(out_norm: u8[>..]&, range: const u8[:]) -> bool {
    let valid, _ = sv_eval_range(range, SV_MODE_VALIDATE, sv_empty_of(range), out_norm);
    return valid;
}

// sv_satisfies reports whether version v satisfies range.
// Returns false if range is syntactically invalid.
fn sv_satisfies(v: SemVer, range: const u8[:]) -> bool {
    var dummy: u8[>..] = [];
    let valid, matched = sv_eval_range(range, SV_MODE_EVAL, v, dummy);
    return valid && matched;
}
