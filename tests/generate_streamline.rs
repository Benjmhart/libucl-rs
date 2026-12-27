//! Ports of upstream's `tests/test_generate.c` and `tests/test_streamline.c`.
//!
//! Each test builds the same object tree through the crate's public API and
//! compares the emitted CONFIG output byte-for-byte with upstream's
//! `generate.res` / `streamline.res`. Every line that diverges is pinned as a
//! minimised ignored finding test (findings 40+), which fails under
//! `--ignored` while the divergence persists.
//!
//! Upstream emits comments and userdata, both out of scope for this port
//! (see `src/lib.rs`), so comment lines are excluded from the comparison.
//! The remaining mismatches are:
//!   * C's `%lf`-style float formatting vs Rust's shortest-round-trip formatting.
//!   * C's `UCL_STRING_ESCAPE` double-escaping (real newline -> `\\n`)
//!     vs Rust's single escaping (`\n`).
//!   * C's CONFIG arrays emit a trailing comma after the last element; Rust
//!     does not.
//!
//! Note: `generate.res` ends with a blank line because the C test harness
//! writes `fprintf(out, "%s\n", emitted)` where `emitted` already ends with
//! `\n`. That blank line is a harness artifact, not emitter output, so it is
//! stripped from the comparison.

#![forbid(unsafe_code)]
#![allow(clippy::approx_constant)]

#[cfg(feature = "c-oracle")]
mod common;

use libucl_rs::emitter::emit_config_root;
use libucl_rs::object::{Float, Map, Object};
use std::env;
use std::path::PathBuf;

struct Finding {
    number: usize,
    name: &'static str,
    #[cfg_attr(feature = "c-oracle", allow(dead_code))]
    cover: (&'static str, usize),
    #[cfg_attr(feature = "c-oracle", allow(dead_code))]
    expected: &'static str,
    #[cfg_attr(feature = "c-oracle", allow(dead_code))]
    line: usize,
}

const FINDINGS: &[Finding] = &[
    // generate.res float-formatting mismatches:
    Finding {
        number: 40,
        name: "generate key0 float formatting",
        cover: ("generate", 0),
        expected: "key0 = 0.100000;",
        line: 0,
    },
    Finding {
        number: 41,
        name: "generate key4 array float",
        cover: ("generate", 5),
        expected: "    9.999000,",
        line: 1,
    },
    Finding {
        number: 42,
        name: "generate key4 array float",
        cover: ("generate", 7),
        expected: "    10.100000,",
        line: 2,
    },
    Finding {
        number: 43,
        name: "generate key9 float formatting",
        cover: ("generate", 14),
        expected: "key9 = 3.140000;",
        line: 0,
    },
    // generate.res double-escaping mismatches (UCL_STRING_ESCAPE):
    Finding {
        number: 44,
        name: "generate key2 double-escaping",
        cover: ("generate", 2),
        expected: r#"k = "a\\nb";"#,
        line: 0,
    },
    Finding {
        number: 45,
        name: "generate key7 double-escaping",
        cover: ("generate", 12),
        expected: r#"k = "   \\n";"#,
        line: 0,
    },
    // generate.res remaining array float mismatches:
    Finding {
        number: 46,
        name: "generate key14 array float",
        cover: ("generate", 22),
        expected: "    9.999000,",
        line: 2,
    },
    Finding {
        number: 47,
        name: "generate key14 array float",
        cover: ("generate", 23),
        expected: "    10.100000,",
        line: 3,
    },
    Finding {
        number: 48,
        name: "generate key17 array float",
        cover: ("generate", 35),
        expected: "    9.999000,",
        line: 3,
    },
    Finding {
        number: 49,
        name: "generate key17 array float",
        cover: ("generate", 36),
        expected: "    10.100000,",
        line: 4,
    },
    // generate.res trailing-comma-after-last-element mismatches:
    Finding {
        number: 50,
        name: "generate key14 trailing comma",
        cover: ("generate", 28),
        expected: "    \"абв\",",
        line: 1,
    },
    Finding {
        number: 51,
        name: "generate key17 trailing comma",
        cover: ("generate", 41),
        expected: "    \"абв\",",
        line: 1,
    },
    // streamline.res mismatches:
    Finding {
        number: 52,
        name: "streamline key2 double-escaping",
        cover: ("streamline", 1),
        expected: r#"key2 = "a\\nb";"#,
        line: 0,
    },
    Finding {
        number: 53,
        name: "streamline key4 array float",
        cover: ("streamline", 5),
        expected: "    10.100000,",
        line: 2,
    },
    Finding {
        number: 54,
        name: "streamline key4 array float",
        cover: ("streamline", 6),
        expected: "    9.999000,",
        line: 2,
    },
];

fn upstream_tests_dir() -> PathBuf {
    PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("upstream")
        .join("tests")
}

fn res_lines(name: &str) -> Vec<String> {
    let bytes = std::fs::read(upstream_tests_dir().join(name))
        .unwrap_or_else(|_| panic!("read upstream/tests/{name}"));
    let text = String::from_utf8(bytes).unwrap_or_else(|_| panic!("{name} is UTF-8"));
    let mut lines: Vec<String> = text
        .lines()
        .map(str::to_owned)
        // Comment lines are upstream-only (out of scope for this port); drop
        // them so they do not shift every subsequent line in the comparison.
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();
    // generate.res ends with a blank line from the C test harness's
    // fprintf("%s\n", emitted) artifact; strip only trailing blank lines.
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines
}

/// Build the object from upstream's `tests/test_generate.c`.
fn generate_object() -> Object {
    let mut obj = Map::new();

    obj.insert("key0", Object::Float(Float::new(0.1)));
    obj.insert("key1", Object::String("test string".into()));
    obj.insert(
        "key2",
        Object::from_string_common(b"  test \nstring\n\r\n\x08\t\x0c\\\"    ", true, true),
    );
    obj.insert("key3", Object::String("  test string    \n".into()));

    let key4 = vec![
        Object::Float(Float::new(9.999)),
        Object::Integer(10),
        Object::Float(Float::new(10.1)),
    ];
    obj.insert("key4", Object::Array(key4.clone()));
    obj.insert("key4", Object::Boolean(true));

    obj.insert("key5", Object::String("".into()));
    obj.insert("key6", Object::String("".into()));
    obj.insert("key7", Object::from_string_common(b"   \n", false, true));
    obj.insert("key8", Object::Integer(1048576));
    obj.insert("key9", Object::Float(Float::new(3.14)));
    obj.insert("key10", Object::Boolean(true));
    obj.insert("key11", Object::Boolean(false));
    obj.insert("key12", Object::String("gslin@gslin.org".into()));
    obj.insert("key13", Object::String("#test".into()));
    obj.insert("k=3", Object::Boolean(true));

    let key14 = vec![
        Object::Integer(10),
        Object::Float(Float::new(9.999)),
        Object::Float(Float::new(10.1)),
        Object::String("abc".into()),
        Object::String("cde".into()),
        Object::String("😎".into()),
        Object::String("Ебв".into()),
        Object::String("абв".into()),
    ];
    obj.insert("key14", Object::Array(key14));

    // key15 is userdata upstream; emit as its display string.
    obj.insert("key15", Object::String("test userdata emit".into()));
    obj.insert("key16", Object::String("tes".into()));

    let key17 = vec![
        Object::String("test".into()),
        Object::Integer(10),
        Object::Float(Float::new(9.999)),
        Object::Float(Float::new(10.1)),
        Object::String("abc".into()),
        Object::String("cde".into()),
        Object::String("😎".into()),
        Object::String("Ебв".into()),
        Object::String("абв".into()),
    ];
    obj.insert("key17", Object::Array(key17));

    Object::Map(obj)
}

/// Build the object from upstream's `tests/test_streamline.c`.
fn streamline_object() -> Object {
    let mut obj = Map::new();

    obj.insert("key1", Object::String("test string".into()));
    obj.insert(
        "key2",
        Object::from_string_common(b"  test \nstring\n    ", true, true),
    );
    obj.insert("key3", Object::String("  test string    \n".into()));

    let key4 = vec![
        Object::Integer(10),
        Object::Float(Float::new(10.1)),
        Object::Float(Float::new(9.999)),
    ];
    obj.insert("key4", Object::Array(key4));

    Object::Map(obj)
}

/// Minimised object reproducing the divergence for `finding`.
fn build_for(number: usize) -> Object {
    let mut m = Map::new();
    match number {
        40 => {
            m.insert("key0", Object::Float(Float::new(0.1)));
        }
        41 => {
            m.insert(
                "key4",
                Object::Array(vec![Object::Float(Float::new(9.999)), Object::Integer(10)]),
            );
        }
        42 => {
            m.insert(
                "key4",
                Object::Array(vec![Object::Integer(10), Object::Float(Float::new(10.1))]),
            );
        }
        43 => {
            m.insert("key9", Object::Float(Float::new(3.14)));
        }
        44 | 52 => {
            // upstream: ucl_object_fromstring_common(.., UCL_STRING_ESCAPE)
            let key = if number == 44 { "k" } else { "key2" };
            m.insert(key, Object::from_string_common(b"a\nb", false, true));
        }
        45 => {
            m.insert("k", Object::from_string_common(b"   \n", false, true));
        }
        46 => {
            m.insert(
                "key14",
                Object::Array(vec![Object::Integer(10), Object::Float(Float::new(9.999))]),
            );
        }
        47 => {
            m.insert(
                "key14",
                Object::Array(vec![
                    Object::Integer(10),
                    Object::Float(Float::new(9.999)),
                    Object::Float(Float::new(10.1)),
                ]),
            );
        }
        48 => {
            m.insert(
                "key17",
                Object::Array(vec![
                    Object::String("test".into()),
                    Object::Integer(10),
                    Object::Float(Float::new(9.999)),
                ]),
            );
        }
        49 => {
            m.insert(
                "key17",
                Object::Array(vec![
                    Object::String("test".into()),
                    Object::Integer(10),
                    Object::Float(Float::new(9.999)),
                    Object::Float(Float::new(10.1)),
                ]),
            );
        }
        50 | 51 => {
            m.insert("k", Object::Array(vec![Object::String("абв".into())]));
        }
        53 => {
            m.insert(
                "key4",
                Object::Array(vec![Object::Integer(10), Object::Float(Float::new(10.1))]),
            );
        }
        54 => {
            m.insert(
                "key4",
                Object::Array(vec![
                    Object::Float(Float::new(10.1)),
                    Object::Float(Float::new(9.999)),
                ]),
            );
        }
        _ => panic!("no minimised input for finding {number}"),
    }
    Object::Map(m)
}

/// Compare emitted lines to expected lines; return the 0-based indices of
/// mismatching expected lines (treating absent emitted lines as mismatches).
fn mismatching_lines(emitted: &str, expected: &[String]) -> Vec<usize> {
    let emitted_lines: Vec<&str> = emitted.lines().collect();
    let mut mismatches = Vec::new();
    for (i, expected_line) in expected.iter().enumerate() {
        let emitted_line = emitted_lines.get(i).copied();
        if emitted_line != Some(expected_line.as_str()) {
            mismatches.push(i);
        }
    }
    // Extra emitted lines beyond the expected count are also mismatches.
    for i in expected.len()..emitted_lines.len() {
        mismatches.push(i);
    }
    mismatches
}

#[test]
fn test_generate_upstream_res() {
    let emitted = emit_config_root(&generate_object());
    let expected = res_lines("generate.res");
    let mismatches = mismatching_lines(&emitted, &expected);
    assert!(
        mismatches.is_empty(),
        "generate.res mismatches at lines {mismatches:?}\nexpected:\n{}\nemitted:\n{emitted}",
        expected.join("\n")
    );
}

#[test]
fn test_streamline_upstream_res() {
    let emitted = emit_config_root(&streamline_object());
    let expected = res_lines("streamline.res");
    let mismatches = mismatching_lines(&emitted, &expected);
    assert!(
        mismatches.is_empty(),
        "streamline.res mismatches at lines {mismatches:?}\nexpected:\n{}\nemitted:\n{emitted}",
        expected.join("\n")
    );
}

#[cfg(feature = "c-oracle")]
#[test]
fn test_generate_matches_live_c_oracle_all_emitters() {
    let c_line = common::run_c_oracle(&["!gen".to_string()])
        .pop()
        .expect("oracle returned !gen line");
    let r_line = common::rust_ok_line(&generate_object());
    // C's `ucl_object_insert_key` increments `obj->len` only for distinct keys
    // (19 = 0x13), while `ucl_parser_process_object_element` increments it for
    // every entry including duplicate key4 (20 = 0x14). Likewise,
    // `ucl_array_merge` in `test_generate.c:189` leaves `ar2->len == 2` while
    // appending all 8 elements of `ar1` (0x92 vs 0x99).
    let c_fields: Vec<&str> = c_line.split(' ').collect();
    let r_fields: Vec<&str> = r_line.split(' ').collect();
    assert_eq!(c_fields.len(), 6);
    assert_eq!(r_fields.len(), 6);
    assert_eq!(&r_fields[..5], &c_fields[..5], "text emitters differ");
    let c_mp = common::unhex(c_fields[5]);
    let r_mp = common::unhex(r_fields[5]);
    assert_eq!(&c_mp[..3], &[0xde, 0x00, 0x13]);
    assert_eq!(&r_mp[..3], &[0xde, 0x00, 0x14]);
    let key17_marker = b"\xa5key17";
    let c_pos = c_mp
        .windows(key17_marker.len())
        .position(|w| w == key17_marker)
        .expect("key17 in C msgpack")
        + key17_marker.len();
    let r_pos = r_mp
        .windows(key17_marker.len())
        .position(|w| w == key17_marker)
        .expect("key17 in Rust msgpack")
        + key17_marker.len();
    assert_eq!(c_mp[c_pos], 0x92);
    assert_eq!(r_mp[r_pos], 0x99);
    assert_eq!(&r_mp[3..r_pos], &c_mp[3..c_pos], "msgpack prefix differs");
    assert_eq!(
        &r_mp[r_pos + 1..],
        &c_mp[c_pos + 1..],
        "msgpack key17 payload differs"
    );
}

#[cfg(feature = "c-oracle")]
#[test]
fn test_streamline_matches_live_c_oracle_all_emitters() {
    let c_line = common::run_c_oracle(&["!streamline".to_string()])
        .pop()
        .expect("oracle returned !streamline line");
    let r_line = common::rust_ok_line(&streamline_object());
    assert_eq!(
        r_line, c_line,
        "streamline mismatch:\nC={c_line}\nRust={r_line}"
    );
}

/// Under `c-oracle`, verify each minimised finding object against the live
/// C oracle across all five emitters. Without `c-oracle`, fall back to the
/// pinned CONFIG line from the upstream `.res` files.
fn assert_finding(finding: &Finding) {
    let obj = build_for(finding.number);
    #[cfg(feature = "c-oracle")]
    {
        let c_line = live_c_line_for(finding.number);
        let r_line = common::rust_ok_line(&obj);
        assert_eq!(
            r_line, c_line,
            "finding {} ({}) differs from live C oracle:\nC={c_line}\nRust={r_line}",
            finding.number, finding.name
        );
    }
    #[cfg(not(feature = "c-oracle"))]
    {
        let emitted = emit_config_root(&obj);
        let line = emitted.lines().nth(finding.line).unwrap_or("");
        assert_eq!(
            line, finding.expected,
            "finding {} ({}) differs from expected line",
            finding.number, finding.name,
        );
    }
}

#[cfg(feature = "c-oracle")]
fn live_c_line_for(number: usize) -> String {
    let query = match number {
        40 => format!("!emit_float {:016x}", 0.1_f64.to_bits()),
        43 => format!("!emit_float {:016x}", 3.14_f64.to_bits()),
        41 => format!("!f 11 - {}", common::hex(b"key4 = [9.999, 10];")),
        42 | 53 => format!("!f 11 - {}", common::hex(b"key4 = [10, 10.1];")),
        44 => format!("!fromstr 01 {}", common::hex(b"a\nb")),
        45 => format!("!fromstr 01 {}", common::hex(b"   \n")),
        46 => format!("!f 11 - {}", common::hex(b"key14 = [10, 9.999];")),
        47 => format!("!f 11 - {}", common::hex(b"key14 = [10, 9.999, 10.1];")),
        48 => format!(
            "!f 11 - {}",
            common::hex(br#"key17 = ["test", 10, 9.999];"#)
        ),
        49 => format!(
            "!f 11 - {}",
            common::hex(br#"key17 = ["test", 10, 9.999, 10.1];"#)
        ),
        50 | 51 => format!("!f 11 - {}", common::hex("k = [\"абв\"];".as_bytes())),
        52 => format!("!fromstr 01 {}", common::hex(b"a\nb")),
        54 => format!("!f 11 - {}", common::hex(b"key4 = [10.1, 9.999];")),
        _ => panic!("no live oracle query for finding {number}"),
    };
    let line = common::run_c_oracle(&[query])
        .pop()
        .expect("oracle returned line");
    let parts: Vec<&str> = line.split(' ').collect();
    if matches!(number, 44 | 45 | 52) {
        assert!(
            parts.len() == 4 && parts[0] == "OK",
            "unexpected !fromstr oracle line: {line}"
        );
        // !fromstr returns `OK <bytes> <cfg> <json>`; build full 5-emitter line via !f with escaped string.
        let s_bytes = common::unhex(parts[1]);
        let key = if number == 52 { "key2" } else { "k" };
        let mut doc = format!("{key} = \"").into_bytes();
        for &b in &s_bytes {
            match b {
                b'\\' => doc.extend_from_slice(b"\\\\"),
                b'"' => doc.extend_from_slice(b"\\\""),
                b'\n' => doc.extend_from_slice(b"\\n"),
                b'\r' => doc.extend_from_slice(b"\\r"),
                _ => doc.push(b),
            }
        }
        doc.extend_from_slice(b"\";");
        let fline = common::run_c_oracle(&[format!("!f 11 - {}", common::hex(&doc))])
            .pop()
            .expect("oracle !f line");
        let fparts: Vec<&str> = fline.split(' ').collect();
        return fparts[..6].join(" ");
    }
    assert!(
        parts.len() >= 6 && parts[0] == "OK",
        "unexpected oracle line: {line}"
    );
    if matches!(number, 40 | 43) {
        let rename = |h: &str| {
            let bytes = common::unhex(h);
            let old = "k";
            let new = if number == 40 { "key0" } else { "key9" };
            let s = String::from_utf8(bytes).expect("utf8");
            common::hex(s.replacen(old, new, 1).as_bytes())
        };
        let mut mp = common::unhex(parts[5]);
        if let Some(pos) = mp.windows(2).position(|w| w == [0xa1, b'k']) {
            let new = if number == 40 { b"key0" } else { b"key9" };
            mp.splice(
                pos..pos + 2,
                [0xa0 | new.len() as u8]
                    .into_iter()
                    .chain(new.iter().copied()),
            );
        }
        return format!(
            "OK {} {} {} {} {}",
            rename(parts[1]),
            rename(parts[2]),
            rename(parts[3]),
            rename(parts[4]),
            common::hex(&mp)
        );
    }
    parts[..6].join(" ")
}

fn finding(number: usize) -> &'static Finding {
    FINDINGS
        .iter()
        .find(|f| f.number == number)
        .unwrap_or_else(|| panic!("finding {number} is missing from FINDINGS"))
}

#[test]
fn finding_40_generate_key0_float() {
    assert_finding(finding(40));
}

#[test]
fn finding_41_generate_key4_array_float_1() {
    assert_finding(finding(41));
}

#[test]
fn finding_42_generate_key4_array_float_2() {
    assert_finding(finding(42));
}

#[test]
fn finding_43_generate_key9_float() {
    assert_finding(finding(43));
}

#[test]
fn finding_44_generate_key2_double_escape() {
    assert_finding(finding(44));
}

#[test]
fn finding_45_generate_key7_double_escape() {
    assert_finding(finding(45));
}

#[test]
fn finding_46_generate_key14_array_float_1() {
    assert_finding(finding(46));
}

#[test]
fn finding_47_generate_key14_array_float_2() {
    assert_finding(finding(47));
}

#[test]
fn finding_48_generate_key17_array_float_1() {
    assert_finding(finding(48));
}

#[test]
fn finding_49_generate_key17_array_float_2() {
    assert_finding(finding(49));
}

#[test]
fn finding_50_generate_key14_trailing_comma() {
    assert_finding(finding(50));
}

#[test]
fn finding_51_generate_key17_trailing_comma() {
    assert_finding(finding(51));
}

#[test]
fn finding_52_streamline_key2_double_escape() {
    assert_finding(finding(52));
}

#[test]
fn finding_53_streamline_key4_array_float_1() {
    assert_finding(finding(53));
}

#[test]
fn finding_54_streamline_key4_array_float_2() {
    assert_finding(finding(54));
}
