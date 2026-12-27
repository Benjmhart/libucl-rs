//! Differential tests against every upstream `tests/basic` case, comparing the
//! Rust port against the C oracle built from the unmodified upstream sources.
//!
//! Every basic case must either match the C oracle byte-for-byte (including
//! the complete error line) or be covered by a minimised, documented finding
//! that has its own ignored regression test. Those ignored tests fail under
//! `--ignored` by design and are listed in `FINDINGS.md`.

#![cfg(feature = "c-oracle")]
#![forbid(unsafe_code)]

mod common;

use common::{
    Comparison, compare, compare_all, file_hex, hex, manifest_dir, oracle_lines_equal,
    run_c_oracle, run_rust_hex,
};

struct Finding {
    number: usize,
    name: &'static str,
    /// Shortest hex-encoded input that still reproduces this divergence.
    input_hex: &'static str,
    /// Upstream `tests/basic` files whose divergence this finding covers.
    covers_basic: &'static [&'static str],
}

/// Findings fixed in src/: their regression tests below run un-ignored and
/// must match C; the still-diverging checks in `differential_upstream_basic`
/// apply only to the open ones.
const FIXED: &[usize] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27,
];

const FINDINGS: &[Finding] = &[
    Finding {
        number: 1,
        name: "macro error message uses C diagnostic text",
        input_hex: "2e",
        covers_basic: &[
            "9.in", "13.in", "14.in", "15.in", "16.in", "18.in", "19.in", "23.in", "load.in",
        ],
    },
    Finding {
        number: 2,
        name: "leftover dot after a value is treated as a macro",
        input_hex: "613d2e2e",
        covers_basic: &["1.in"],
    },
    Finding {
        number: 3,
        name: "unquoted values containing spaces are split",
        input_hex: "613d622063",
        covers_basic: &["3.in", "12.in"],
    },
    Finding {
        number: 4,
        name: "trailing backslash in a multi-word unquoted value",
        input_hex: "613d6220635c",
        covers_basic: &["17.in"],
    },
    Finding {
        number: 5,
        name: "named-key hierarchy is rejected",
        input_hex: "612062207b7d",
        covers_basic: &["8.in", "10.in"],
    },
    Finding {
        number: 6,
        name: "invalid UTF-8 bytes are replaced lossily",
        input_hex: "ff3d31",
        covers_basic: &["22.in"],
    },
    Finding {
        number: 7,
        name: "unquoted ${} value stops at the closing brace",
        input_hex: "613d247b7d",
        covers_basic: &["3.in"],
    },
    Finding {
        number: 8,
        name: "heredoc terminator handling",
        input_hex: "613d3c3c",
        covers_basic: &["4.in"],
    },
    Finding {
        number: 9,
        name: "unit suffix result is emitted as float instead of integer",
        input_hex: "613d316b",
        covers_basic: &["2.in"],
    },
    Finding {
        number: 10,
        name: "numeric prefix with unknown suffix becomes an integer",
        input_hex: "613d3162",
        covers_basic: &["2.in"],
    },
    Finding {
        number: 11,
        name: "float formatting uses Rust display instead of C formatting",
        input_hex: "613d322e35",
        covers_basic: &["1.in", "2.in", "8.in"],
    },
    Finding {
        number: 12,
        name: "CONFIG scalar array lacks trailing comma",
        input_hex: "5b315d",
        covers_basic: &["2.in"],
    },
    Finding {
        number: 13,
        name: "YAML array has an extra blank line before closing bracket",
        input_hex: "613d5b315d",
        covers_basic: &["2.in"],
    },
    Finding {
        number: 14,
        name: "YAML nested map entries lack separating commas",
        input_hex: "613d7b623d313b633d327d",
        covers_basic: &["2.in"],
    },
    Finding {
        number: 15,
        name: "consecutive repeated keys are not grouped as implicit arrays",
        input_hex: "613d310a613d32",
        covers_basic: &["1.in", "2.in", "3.in", "comments.in", "issue312.in"],
    },
    Finding {
        number: 16,
        name: "MessagePack string length encoding threshold differs",
        input_hex: "613d78787878787878787878787878787878",
        covers_basic: &["escapes.in"],
    },
    Finding {
        number: 17,
        name: "single-quoted escape sequences are decoded",
        input_hex: "613d275c6e27",
        covers_basic: &["squote.in"],
    },
    Finding {
        number: 18,
        name: "CONFIG emitter loses single-quoted string spelling",
        input_hex: "613d2727",
        covers_basic: &["squote.in"],
    },
    Finding {
        number: 19,
        name: "non-consecutive repeated keys are not grouped",
        input_hex: "613d313b623d323b613d33",
        covers_basic: &["2.in"],
    },
    Finding {
        number: 20,
        name: "YAML flattens maps nested inside arrays",
        input_hex: "5b7b613d317d5d",
        covers_basic: &[],
    },
    Finding {
        number: 21,
        name: "CONFIG adds separator commas between array maps",
        input_hex: "5b7b613d317d7b623d327d5d",
        covers_basic: &[],
    },
    Finding {
        number: 22,
        name: "empty document emission",
        input_hex: "-",
        covers_basic: &[],
    },
    Finding {
        number: 23,
        name: "empty collection emission",
        input_hex: "5b5d",
        covers_basic: &["8.in"],
    },
    Finding {
        number: 24,
        name: "unmatched container error code and message",
        input_hex: "7b",
        covers_basic: &[],
    },
    Finding {
        number: 25,
        name: "signed hexadecimal numbers are not parsed",
        input_hex: "613d2d307831",
        covers_basic: &["1.in"],
    },
    Finding {
        number: 26,
        name: "invalid hex token drops its alphabetic suffix",
        input_hex: "613d307872",
        covers_basic: &["1.in"],
    },
    Finding {
        number: 27,
        name: "unquoted value stops at brackets",
        input_hex: "613d785b5d",
        covers_basic: &["3.in"],
    },
];

fn basic_inputs() -> Vec<(String, String)> {
    let root = manifest_dir().join("upstream").join("tests").join("basic");
    let mut inputs = Vec::new();
    for entry in std::fs::read_dir(&root).expect("read upstream/tests/basic") {
        let entry = entry.expect("basic dir entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("in") {
            let name = path
                .file_name()
                .expect("basic file name")
                .to_string_lossy()
                .into_owned();
            inputs.push((name, file_hex(&path)));
        }
    }
    inputs.sort_by(|left, right| left.0.cmp(&right.0));
    inputs
}

fn finding(number: usize) -> &'static Finding {
    FINDINGS
        .iter()
        .find(|finding| finding.number == number)
        .unwrap_or_else(|| panic!("finding {number} is missing from FINDINGS"))
}

fn assert_finding(number: usize) {
    let finding = finding(number);
    let input = finding.input_hex.to_string();
    compare(&[input]);
}

#[test]
fn differential_upstream_basic() {
    let mut numbers: Vec<usize> = FINDINGS.iter().map(|f| f.number).collect();
    numbers.sort_unstable();
    assert_eq!(
        numbers,
        (1..=FINDINGS.len()).collect::<Vec<_>>(),
        "FINDINGS must be numbered consecutively"
    );

    let cases = basic_inputs();
    assert!(!cases.is_empty(), "no upstream basic cases found");
    let inputs: Vec<String> = cases.iter().map(|(_, input)| input.clone()).collect();
    let results = compare_all(&inputs);

    let mut uncovered = Vec::new();
    for ((name, _), result) in cases.iter().zip(&results) {
        if result.matched {
            continue;
        }
        let covered = FINDINGS
            .iter()
            .filter(|f| !FIXED.contains(&f.number))
            .any(|finding| finding.covers_basic.contains(&name.as_str()));
        if !covered {
            uncovered.push(format!(
                "{name} input={}\nC={}\nRust={}",
                result.input, result.expected, result.actual
            ));
        }
    }
    assert!(
        uncovered.is_empty(),
        "every diverging basic case must match C or be covered by an ignored finding test:\n{}",
        uncovered.join("\n---\n")
    );

    for finding in FINDINGS.iter().filter(|f| !FIXED.contains(&f.number)) {
        for name in finding.covers_basic {
            let index = cases
                .iter()
                .position(|(case, _)| case == name)
                .unwrap_or_else(|| {
                    panic!("finding {} lists unknown basic case {name}", finding.number)
                });
            assert!(
                !results[index].matched,
                "finding {} lists {} as covered but it matches C:\nC={}\nRust={}",
                finding.number, name, results[index].expected, results[index].actual
            );
        }
    }

    let open: Vec<&Finding> = FINDINGS
        .iter()
        .filter(|f| !FIXED.contains(&f.number))
        .collect();
    let finding_inputs: Vec<String> = open
        .iter()
        .map(|finding| finding.input_hex.to_string())
        .collect();
    let finding_results = compare_all(&finding_inputs);
    let mut stale = Vec::new();
    for (finding, result) in open.iter().zip(&finding_results) {
        if result.matched {
            stale.push(format!(
                "finding {} ({}) input={}\nC={}\nRust={}",
                finding.number, finding.name, result.input, result.expected, result.actual
            ));
        }
    }
    assert!(
        stale.is_empty(),
        "documented findings must still diverge from C; update or remove them:\n{}",
        stale.join("\n---\n")
    );
}

#[test]
fn full_error_line_comparison_for_unmatched_containers() {
    let inputs = vec![hex(b"a = {"), hex(b"[1,2")];
    let expected = run_c_oracle(&inputs);
    let expected_lines = vec![
        "ERR 5 6d656d6f72793a3120756e6d617463686564206f70656e20627261636520617420313b20 1 5"
            .to_string(),
        "ERR 5 6d656d6f72793a3120756e6d617463686564206f70656e20627261636520617420313b20 1 4"
            .to_string(),
    ];
    assert_eq!(expected, expected_lines);

    let actual: Vec<String> = inputs.iter().map(|input| run_rust_hex(input)).collect();
    for index in 0..inputs.len() {
        assert!(oracle_lines_equal(&expected[index], &expected[index]));
        assert!(
            oracle_lines_equal(&expected[index], &actual[index]),
            "input={} C={} Rust={}",
            inputs[index],
            expected[index],
            actual[index]
        );
    }
    let compared: Vec<Comparison> = compare_all(&inputs);
    assert!(compared.iter().all(|result| result.matched));

    // Changing only the error message, code, line, or column must make the
    // full error line comparison fail.
    let message = "6d656d6f72793a3120756e6d617463686564206f70656e20627261636520617420313b20";
    let changed_message = expected[0].replace(message, "756e7465726d696e61746564206f626a656374");
    assert!(!oracle_lines_equal(&expected[0], &changed_message));
    let changed_code = expected[0].replace("ERR 5 ", "ERR 1 ");
    assert!(!oracle_lines_equal(&expected[0], &changed_code));
    let changed_line = expected[0].replace(" 1 5", " 2 5");
    assert!(!oracle_lines_equal(&expected[0], &changed_line));
    let changed_column = expected[0].replace(" 1 5", " 1 6");
    assert!(!oracle_lines_equal(&expected[0], &changed_column));
}

// Each finding is pinned as an ignored regression test. Under `--ignored`
// every test below must fail; if one is un-ignored, `cargo test` fails too.

#[test]
fn finding_01_macro_error_message() {
    assert_finding(1);
}

#[test]
fn finding_02_leftover_dot_macro() {
    assert_finding(2);
}

#[test]
fn finding_03_unquoted_spaces() {
    assert_finding(3);
}

#[test]
fn finding_04_trailing_backslash() {
    assert_finding(4);
}

#[test]
fn finding_05_named_key_hierarchy() {
    assert_finding(5);
}

#[test]
fn finding_06_invalid_utf8() {
    assert_finding(6);
}

#[test]
fn finding_07_unquoted_dollar_brace() {
    assert_finding(7);
}

#[test]
fn finding_08_heredoc_terminator() {
    assert_finding(8);
}

#[test]
fn finding_09_suffix_typing() {
    assert_finding(9);
}

#[test]
fn finding_10_unknown_suffix() {
    assert_finding(10);
}

#[test]
fn finding_11_float_formatting() {
    assert_finding(11);
}

#[test]
fn finding_12_config_array_comma() {
    assert_finding(12);
}

#[test]
fn finding_13_yaml_array_blank_line() {
    assert_finding(13);
}

#[test]
fn finding_14_yaml_nested_map_comma() {
    assert_finding(14);
}

#[test]
fn finding_15_consecutive_repeated_keys() {
    assert_finding(15);
}

#[test]
fn finding_16_msgpack_string_length() {
    assert_finding(16);
}

#[test]
fn finding_17_single_quote_escapes() {
    assert_finding(17);
}

#[test]
fn finding_18_config_single_quote_style() {
    assert_finding(18);
}

#[test]
fn finding_19_nonconsecutive_repeated_keys() {
    assert_finding(19);
}

#[test]
fn finding_20_yaml_map_in_array() {
    assert_finding(20);
}

#[test]
fn finding_21_config_map_array_comma() {
    assert_finding(21);
}

#[test]
fn finding_22_empty_document() {
    assert_finding(22);
}

#[test]
fn finding_23_empty_collections() {
    assert_finding(23);
}

#[test]
fn finding_24_unmatched_delimiter() {
    assert_finding(24);
}

#[test]
fn finding_25_signed_hex() {
    assert_finding(25);
}

#[test]
fn finding_26_hex_suffix() {
    assert_finding(26);
}

#[test]
fn finding_27_unquoted_bracket() {
    assert_finding(27);
}

fn collect_files_with_ext(dir: &std::path::Path, ext: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            let name = path
                .file_name()
                .expect("file name")
                .to_string_lossy()
                .into_owned();
            out.push((name, file_hex(&path)));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn differential_upstream_inc_conf_and_schema() {
    let tests_dir = manifest_dir().join("upstream").join("tests");
    let mut files = Vec::new();
    for (name, h) in collect_files_with_ext(&tests_dir.join("basic"), "inc") {
        files.push((format!("basic/{name}"), h));
    }
    for (name, h) in collect_files_with_ext(&tests_dir.join("basic").join("include_dir"), "conf") {
        files.push((format!("basic/include_dir/{name}"), h));
    }
    for (name, h) in collect_files_with_ext(&tests_dir.join("schema"), "json") {
        files.push((format!("schema/{name}"), h));
    }
    assert!(
        files.len() >= 40,
        "expected >= 40 .inc/.conf/.json files, got {}",
        files.len()
    );

    for lowercase_keys in [true, false] {
        let specs: Vec<common::FlagSpec<'_>> = files
            .iter()
            .map(|(_, h)| (true, lowercase_keys, vec![], h.clone()))
            .collect();
        let expected = common::run_c_oracle_flags(&specs);
        let mut diffs = Vec::new();
        for ((name, h), c_line) in files.iter().zip(&expected) {
            let bytes = common::unhex(h);
            let r_line = common::run_rust_flags(true, lowercase_keys, &[], &bytes);
            if r_line != *c_line {
                diffs.push(format!(
                    "{name} (lc={lowercase_keys})\nC={c_line}\nRust={r_line}"
                ));
            }
        }
        assert!(
            diffs.is_empty(),
            "divergences in upstream .inc/.conf/.json (lc={lowercase_keys}):\n{}",
            diffs.join("\n---\n")
        );
    }
}

#[test]
fn differential_variable_expansion_and_flags() {
    let vars: Vec<(&str, &str)> = vec![
        ("A", "alpha"),
        ("AB", "alphabeta"),
        ("ABI", "unknown"),
        ("EMPTY", ""),
        ("DOLLAR", "$A"),
        ("VAR_1", "one"),
    ];
    let docs: &[&[u8]] = &[
        b"k = \"$ABI\";",
        b"k = \"${ABI}\";",
        b"k = \"$$ABI\";",
        b"k = \"$A $AB $ABI\";",
        b"k = \"${A}${AB}${ABI}\";",
        b"k = \"$ABItest\";",
        b"k = \"${ABItest}\";",
        b"k = \"$MISSING\";",
        b"k = \"${MISSING}\";",
        b"k = \"$EMPTY\";",
        b"k = \"${EMPTY}\";",
        b"k = \"$DOLLAR\";",
        b"k = \"${DOLLAR}\";",
        b"k = \"${\";",
        b"k = \"$\";",
        b"k = '$ABI';",
        b"k = '${ABI}';",
        b"k = $ABI;",
        b"k = ${ABI};",
        b"k = <<EOD\nhello $ABI ${VAR_1} $$A\nEOD\n",
        b"\"$ABI\" = \"$VAR_1\";",
        b"Key = 1; key = 2; KEY = 3;",
        b"\"\\u0041\" = 1; a = 2;",
    ];
    let mut specs = Vec::new();
    let mut meta = Vec::new();
    for dm in [false, true] {
        for lc in [true, false] {
            for doc in docs {
                specs.push((dm, lc, vars.clone(), hex(doc)));
                meta.push((dm, lc, *doc));
            }
        }
    }
    let expected = common::run_c_oracle_flags(&specs);
    let mut diffs = Vec::new();
    for ((dm, lc, doc), c_line) in meta.iter().zip(&expected) {
        let r_line = common::run_rust_flags(*dm, *lc, &vars, doc);
        if r_line != *c_line {
            diffs.push(format!(
                "dm={dm} lc={lc} input={}\nC={c_line}\nRust={r_line}",
                hex(doc)
            ));
        }
    }
    assert!(
        diffs.is_empty(),
        "variable/flag divergences:\n{}",
        diffs.join("\n---\n")
    );
}

#[test]
fn differential_from_string_common() {
    let inputs: &[&[u8]] = &[
        b"",
        b"   ",
        b"  hello  ",
        b"\t\n\r\x0b\x0c abc \t\n\r",
        b"a\nb\rc\x08d\te\x0cf\\\"g",
        b"  \x0b  \n  ",
        b"plain",
    ];
    let mut cases = Vec::new();
    let mut meta = Vec::new();
    for trim in [false, true] {
        for escape in [false, true] {
            for input in inputs {
                cases.push((trim, escape, hex(input)));
                meta.push((trim, escape, *input));
            }
        }
    }
    let expected = common::run_c_oracle_fromstr(&cases);
    let mut diffs = Vec::new();
    for ((trim, escape, input), c_line) in meta.iter().zip(&expected) {
        let obj = libucl_rs::object::Object::from_string_common(input, *trim, *escape);
        let mut map = libucl_rs::object::Map::new();
        map.insert("k", obj.clone());
        let root = libucl_rs::object::Object::Map(map);
        let r_line = format!(
            "OK {} {} {}",
            hex(obj.as_bytes().expect("string")),
            hex(&libucl_rs::emitter::emit_config_bytes(&root)),
            hex(&libucl_rs::emitter::emit_json_bytes(&root))
        );
        if r_line != *c_line {
            diffs.push(format!(
                "trim={trim} escape={escape} input={}\nC={c_line}\nRust={r_line}",
                hex(input)
            ));
        }
    }
    assert!(
        diffs.is_empty(),
        "from_string_common divergences:\n{}",
        diffs.join("\n---\n")
    );
}
