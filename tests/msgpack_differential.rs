//! MessagePack differential tests against the C oracle.
//!
//! These tests cover both self round trips (UCL -> MessagePack -> parse),
//! cross-decoding (C-emitted MessagePack parsed by Rust and vice versa), and
//! direct decoding of raw MessagePack blobs. Every divergence from C is
//! covered by a documented finding and a minimised `#[ignore = "finding N"]`
//! regression test that fails under `--ignored`.

#![cfg(feature = "c-oracle")]
#![forbid(unsafe_code)]

mod common;

use common::{
    decode_msgpack, hex, run_c_oracle, run_c_oracle_msgpack, run_c_oracle_roundtrip, run_rust_hex,
    run_rust_msgpack_hex, run_rust_roundtrip_hex, unhex,
};
use libucl_rs::emitter::emit_msgpack;
use libucl_rs::parser::Parser;

struct DocCase {
    hex: &'static str,
    /// Findings that explain expected divergences in any of the three views
    /// (self round trip, C-emitted MessagePack decoded by Rust, or
    /// Rust-emitted MessagePack decoded by C and Rust).
    covered: &'static [usize],
}

const DOC_CASES: &[DocCase] = &[
    DocCase {
        hex: "613d31",
        covered: &[],
    },
    DocCase {
        hex: "613d313b623d323b633d33",
        covered: &[],
    },
    DocCase {
        hex: "613d747275653b623d66616c73653b633d6e756c6c",
        covered: &[],
    },
    DocCase {
        hex: "613d2268656c6c6f22",
        covered: &[],
    },
    DocCase {
        hex: "613d7b623d317d",
        covered: &[],
    },
    DocCase {
        hex: "613d7b623d7b633d317d7d",
        covered: &[],
    },
    DocCase {
        hex: "613d303b623d3230303b633d36353533353b643d36353533363b653d34323934393637323936",
        covered: &[],
    },
    DocCase {
        hex: "613d2d3333",
        covered: &[],
    },
    DocCase {
        hex: "613d2d3332",
        covered: &[28, 29],
    },
    DocCase {
        hex: "613d2d31",
        covered: &[28, 29],
    },
    DocCase {
        hex: "613d322e35",
        covered: &[11],
    },
    DocCase {
        hex: "613d22785c6e7922",
        covered: &[],
    },
    DocCase {
        hex: "613d225c753033623422",
        covered: &[],
    },
    DocCase {
        hex: "613d223031323334353637383961626364656622",
        covered: &[16, 35],
    },
    DocCase {
        hex: "613d2222",
        covered: &[30],
    },
    DocCase {
        hex: "613d5b5d",
        covered: &[23],
    },
    DocCase {
        hex: "613d7b7d",
        covered: &[23],
    },
    DocCase {
        hex: "613d5b315d",
        covered: &[12, 13],
    },
    DocCase {
        hex: "613d5b312c322c335d",
        covered: &[12, 13],
    },
    DocCase {
        hex: "613d5b747275652c66616c73652c6e756c6c5d",
        covered: &[12, 13],
    },
    DocCase {
        hex: "613d5b7b623d317d2c7b633d327d5d",
        covered: &[20, 21],
    },
    DocCase {
        hex: "613d5b312c7b623d327d2c2278225d",
        covered: &[12, 13, 20, 21],
    },
    DocCase {
        hex: "-",
        covered: &[33],
    },
];

struct MpCase {
    hex: &'static str,
    covered: &'static [usize],
}

const MP_CASES: &[MpCase] = &[
    MpCase {
        hex: "81a16101",
        covered: &[],
    },
    MpCase {
        hex: "82a16101a16202",
        covered: &[],
    },
    MpCase {
        hex: "81a161c3",
        covered: &[],
    },
    MpCase {
        hex: "81a161c0",
        covered: &[],
    },
    MpCase {
        hex: "81a161a161",
        covered: &[],
    },
    MpCase {
        hex: "81a161cc80",
        covered: &[],
    },
    MpCase {
        hex: "81a161cdffff",
        covered: &[],
    },
    MpCase {
        hex: "81a161ce00010000",
        covered: &[],
    },
    MpCase {
        hex: "81a161cf0000000100000000",
        covered: &[],
    },
    MpCase {
        hex: "81a161de0001a16101",
        covered: &[],
    },
    MpCase {
        hex: "81a161df00000001a16101",
        covered: &[],
    },
    MpCase {
        hex: "81a161cb3ff8000000000000",
        covered: &[11],
    },
    MpCase {
        hex: "81a161ca3fc00000",
        covered: &[11],
    },
    MpCase {
        hex: "81a16191a161",
        covered: &[12, 13],
    },
    MpCase {
        hex: "81a161dc001001010101010101010101010101010101",
        covered: &[12, 13],
    },
    MpCase {
        hex: "81a161dd0000001001010101010101010101010101010101",
        covered: &[12, 13],
    },
    MpCase {
        hex: "81a161d91078787878787878787878787878787878",
        covered: &[16],
    },
    MpCase {
        hex: "81a161da00106161616161616161616161616161616161",
        covered: &[16, 36],
    },
    MpCase {
        hex: "81a161b061616161616161616161616161616161",
        covered: &[35],
    },
    MpCase {
        hex: "81a161a0",
        covered: &[30],
    },
    MpCase {
        hex: "81a0a161",
        covered: &[31],
    },
    MpCase {
        hex: "01",
        covered: &[32],
    },
    MpCase {
        hex: "80",
        covered: &[33],
    },
    MpCase {
        hex: "90",
        covered: &[33],
    },
    MpCase {
        hex: "-",
        covered: &[34],
    },
    MpCase {
        hex: "81a1610100",
        covered: &[36],
    },
    MpCase {
        hex: "81a16101ff",
        covered: &[36],
    },
    MpCase {
        hex: "81a161c40178",
        covered: &[37],
    },
    MpCase {
        hex: "81a161c4020102",
        covered: &[37],
    },
    MpCase {
        hex: "81a161e1",
        covered: &[29],
    },
    MpCase {
        hex: "81a161ff",
        covered: &[29],
    },
    MpCase {
        hex: "81a161e0",
        covered: &[29],
    },
    MpCase {
        hex: "81a161d0e1",
        covered: &[28],
    },
    MpCase {
        hex: "81a161d0e0",
        covered: &[28],
    },
    MpCase {
        hex: "81a161d0ff",
        covered: &[28],
    },
    MpCase {
        hex: "81a161d1ffff",
        covered: &[28],
    },
    MpCase {
        hex: "81a161d2ffffffff",
        covered: &[28],
    },
    MpCase {
        hex: "81a161d3ffffffffffffffff",
        covered: &[28],
    },
    MpCase {
        hex: "81a16180",
        covered: &[23],
    },
    MpCase {
        hex: "81a16190",
        covered: &[23],
    },
    MpCase {
        hex: "c1",
        covered: &[38],
    },
    MpCase {
        hex: "81a161c1",
        covered: &[38],
    },
    MpCase {
        hex: "81a161",
        covered: &[38],
    },
    MpCase {
        hex: "ca",
        covered: &[38],
    },
];

/// Findings fixed in src/ (tests/upstream.rs numbers 11-23 and the msgpack
/// numbers below): a case covered only by fixed findings must match C.
const FIXED: &[usize] = &[
    11, 12, 13, 16, 20, 21, 23, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
];

fn has_open(covered: &[usize]) -> bool {
    covered.iter().any(|number| !FIXED.contains(number))
}

fn rust_line(result: Result<String, String>) -> String {
    // A MessagePack decode error is already an oracle error line; anything
    // else (a UCL parse failure in a round trip) cannot equal a C line.
    result.unwrap_or_else(|err| {
        if err.starts_with("ERR ") {
            err
        } else {
            format!("RUSTERR {err}")
        }
    })
}

fn check_doc_line(view: &str, case: &DocCase, c_line: &str, r_line: &Result<String, String>) {
    let matched = match r_line {
        Ok(line) => line == c_line,
        Err(err) => rust_line(Err(err.clone())) == c_line,
    };
    if matched {
        assert!(
            !has_open(case.covered),
            "{view}: {} now matches C but still lists findings {:?}: C={c_line} R={:?}",
            case.hex,
            case.covered,
            r_line
        );
    } else {
        assert!(
            has_open(case.covered),
            "{view}: undocumented divergence for {}: C={c_line} R={}",
            case.hex,
            rust_line(r_line.clone())
        );
    }
}

#[test]
fn msgpack_roundtrip_differential() {
    let hexes: Vec<String> = DOC_CASES.iter().map(|case| case.hex.to_string()).collect();
    let c_lines = run_c_oracle_roundtrip(&hexes);
    let mut divergences = 0usize;
    for (case, (hex_input, c_line)) in DOC_CASES.iter().zip(hexes.iter().zip(c_lines.iter())) {
        let r_line = run_rust_roundtrip_hex(hex_input);
        let matched = match &r_line {
            Ok(line) => line == c_line,
            Err(err) => rust_line(Err(err.clone())) == *c_line,
        };
        if !matched {
            divergences += 1;
        }
        check_doc_line("roundtrip", case, c_line, &r_line);
    }
    println!(
        "msgpack-roundtrips={} divergences={}",
        DOC_CASES.len(),
        divergences
    );
}

#[test]
fn msgpack_cross_decode_both_ways() {
    let hexes: Vec<String> = DOC_CASES.iter().map(|case| case.hex.to_string()).collect();
    let c_plain = run_c_oracle(&hexes);
    let mut c_to_rust = 0usize;
    let mut rust_to_c = 0usize;
    for ((case, hex_input), c_line) in DOC_CASES.iter().zip(hexes.iter()).zip(c_plain.iter()) {
        let fields: Vec<&str> = c_line.split(' ').collect();
        assert_eq!(
            fields.first().copied(),
            Some("OK"),
            "C UCL parse failed for {}: {c_line}",
            case.hex
        );
        assert!(fields.len() == 6, "unexpected oracle line: {c_line}");
        let c_msgpack_hex = fields[5].to_string();

        let input = unhex(hex_input);
        let mut parser = Parser::new(true, true);
        parser.register_variable("ABI", "unknown");
        let obj = parser
            .parse(&input)
            .unwrap_or_else(|err| panic!("Rust UCL parse failed for {}: {err}", case.hex));
        let rust_msgpack_hex = hex(&emit_msgpack(&obj));
        assert_eq!(
            rust_msgpack_hex, c_msgpack_hex,
            "emitted msgpack differs for {}: C={c_msgpack_hex} Rust={rust_msgpack_hex}",
            case.hex
        );

        let c_parse_c = run_c_oracle_msgpack(std::slice::from_ref(&c_msgpack_hex))
            .pop()
            .expect("oracle returned no C->C line");
        let rust_parse_c = run_rust_msgpack_hex(&c_msgpack_hex);
        check_doc_line("c_to_rust", case, &c_parse_c, &rust_parse_c);
        if rust_line(rust_parse_c) != c_parse_c {
            c_to_rust += 1;
        }

        let c_parse_rust = run_c_oracle_msgpack(std::slice::from_ref(&rust_msgpack_hex))
            .pop()
            .expect("oracle returned no Rust->C line");
        let rust_parse_rust = run_rust_msgpack_hex(&rust_msgpack_hex);
        check_doc_line("rust_to_c", case, &c_parse_rust, &rust_parse_rust);
        if rust_line(rust_parse_rust) != c_parse_rust {
            rust_to_c += 1;
        }
    }
    println!(
        "msgpack-cross-roundtrips={} c_to_rust_divergences={} rust_to_c_divergences={}",
        DOC_CASES.len(),
        c_to_rust,
        rust_to_c
    );
}

#[test]
fn msgpack_direct_differential() {
    let hexes: Vec<String> = MP_CASES.iter().map(|case| case.hex.to_string()).collect();
    let c_lines = run_c_oracle_msgpack(&hexes);
    let mut matched = 0usize;
    let mut both_errors = 0usize;
    let mut divergences = 0usize;
    for (case, (hex_input, c_line)) in MP_CASES.iter().zip(hexes.iter().zip(c_lines.iter())) {
        let r_line = run_rust_msgpack_hex(hex_input);
        let outcome = match &r_line {
            Ok(line) if c_line.starts_with("OK") => {
                if line == c_line {
                    "match"
                } else {
                    "diff"
                }
            }
            Ok(_) => "status",
            Err(err) if c_line.starts_with("ERR") => {
                if rust_line(Err(err.clone())) == *c_line {
                    "both-error"
                } else {
                    "diff"
                }
            }
            Err(_) => "status",
        };
        match outcome {
            "match" => {
                matched += 1;
                assert!(
                    !has_open(case.covered),
                    "{} now matches C but still lists findings {:?}",
                    case.hex,
                    case.covered
                );
            }
            "both-error" => {
                both_errors += 1;
                assert!(
                    !has_open(case.covered) || case.covered.contains(&38),
                    "{}: unexpected documented-error coverage {:?}",
                    case.hex,
                    case.covered
                );
            }
            "diff" | "status" => {
                divergences += 1;
                assert!(
                    has_open(case.covered),
                    "undocumented MessagePack divergence for {}: C={} R={}",
                    case.hex,
                    c_line,
                    rust_line(r_line.clone())
                );
            }
            _ => unreachable!(),
        }
    }
    println!(
        "msgpack-direct-cases={} matched={} both_errors={} divergences={}",
        MP_CASES.len(),
        matched,
        both_errors,
        divergences
    );
}

#[test]
fn msgpack_decode_errors_are_results() {
    let inputs = [
        vec![0xc1],
        // Empty input is not here: C accepts it (finding 34).
        vec![0xca],
        vec![0x81, 0xa1, b'a'],
        vec![0x81, 0xa1, b'a', 0x01, 0x00],
    ];
    let hexes: Vec<String> = inputs.iter().map(|d| hex(d)).collect();
    let expected = run_c_oracle_msgpack(&hexes);
    for (data, c_line) in inputs.iter().zip(&expected) {
        let decoded = decode_msgpack(data);
        let r_err = decoded.expect_err(&format!("expected an error for {data:02x?}"));
        assert_eq!(&r_err, c_line, "error differs for {data:02x?}");
    }
    assert!(run_rust_roundtrip_hex(&hex(b"{")).is_err());
    let ok = decode_msgpack(&[0x81, 0xa1, b'a', 0x01]).expect("valid MessagePack must decode");
    assert_eq!(ok.type_name(), "object");
}

#[derive(Clone, Copy)]
enum FindingMode {
    Ucl,
    Direct,
}

struct NewFinding {
    number: usize,
    mode: FindingMode,
    input_hex: &'static str,
    name: &'static str,
}

const NEW_FINDINGS: &[NewFinding] = &[
    NewFinding {
        number: 28,
        mode: FindingMode::Ucl,
        input_hex: "613d2d31",
        name: "MessagePack emitter uses C's nonstandard negative fixint mapping",
    },
    NewFinding {
        number: 29,
        mode: FindingMode::Direct,
        input_hex: "81a161e1",
        name: "MessagePack decoder uses C's nonstandard negative fixint mapping",
    },
    NewFinding {
        number: 30,
        mode: FindingMode::Direct,
        input_hex: "81a161a0",
        name: "MessagePack empty string value rejected by C but accepted by Rust",
    },
    NewFinding {
        number: 31,
        mode: FindingMode::Direct,
        input_hex: "81a0a161",
        name: "MessagePack empty string key rejected by C but accepted by Rust",
    },
    NewFinding {
        number: 32,
        mode: FindingMode::Direct,
        input_hex: "01",
        name: "MessagePack top-level scalar rejected by C but accepted by Rust",
    },
    NewFinding {
        number: 33,
        mode: FindingMode::Direct,
        input_hex: "80",
        name: "MessagePack empty top-level container rejected by C but accepted by Rust",
    },
    NewFinding {
        number: 34,
        mode: FindingMode::Direct,
        input_hex: "-",
        name: "MessagePack empty input accepted by C but rejected by Rust",
    },
    NewFinding {
        number: 35,
        mode: FindingMode::Direct,
        input_hex: "81a161b061616161616161616161616161616161",
        name: "MessagePack fixstr lengths 16..31 are masked to 4 bits",
    },
    NewFinding {
        number: 36,
        mode: FindingMode::Direct,
        input_hex: "81a1610100",
        name: "MessagePack trailing bytes rejected by C but ignored by Rust",
    },
    NewFinding {
        number: 37,
        mode: FindingMode::Direct,
        input_hex: "81a161c40178",
        name: "MessagePack binary values lose their binary type on re-emission",
    },
    NewFinding {
        number: 38,
        mode: FindingMode::Direct,
        input_hex: "c1",
        name: "MessagePack decode errors lack C code, message, line and column",
    },
];

fn render_finding(finding: &NewFinding) -> (String, String) {
    let input = finding.input_hex.to_string();
    match finding.mode {
        FindingMode::Ucl => (
            run_c_oracle(std::slice::from_ref(&input))
                .pop()
                .expect("oracle returned no line"),
            run_rust_hex(&input),
        ),
        FindingMode::Direct => (
            run_c_oracle_msgpack(std::slice::from_ref(&input))
                .pop()
                .expect("oracle returned no line"),
            rust_line(run_rust_msgpack_hex(&input)),
        ),
    }
}

#[test]
fn documented_msgpack_findings_still_diverge() {
    for finding in NEW_FINDINGS
        .iter()
        .filter(|finding| !FIXED.contains(&finding.number))
    {
        let (c_line, r_line) = render_finding(finding);
        assert_ne!(
            c_line, r_line,
            "finding {} ({}) input={} now matches C: {}",
            finding.number, finding.name, finding.input_hex, c_line
        );
    }
}

fn assert_finding(number: usize) {
    let finding = NEW_FINDINGS
        .iter()
        .find(|finding| finding.number == number)
        .unwrap_or_else(|| panic!("finding {number} is missing from NEW_FINDINGS"));
    let (c_line, r_line) = render_finding(finding);
    assert_eq!(
        c_line, r_line,
        "finding {} ({}) input={}",
        finding.number, finding.name, finding.input_hex
    );
}

#[test]
fn finding_28_msgpack_negative_fixint_emit() {
    assert_finding(28);
}

#[test]
fn finding_29_msgpack_negative_fixint_decode() {
    assert_finding(29);
}

#[test]
fn finding_30_msgpack_empty_string_value() {
    assert_finding(30);
}

#[test]
fn finding_31_msgpack_empty_string_key() {
    assert_finding(31);
}

#[test]
fn finding_32_msgpack_top_level_scalar() {
    assert_finding(32);
}

#[test]
fn finding_33_msgpack_empty_top_level_container() {
    assert_finding(33);
}

#[test]
fn finding_34_msgpack_empty_input() {
    assert_finding(34);
}

#[test]
fn finding_35_msgpack_fixstr_length_mask() {
    assert_finding(35);
}

#[test]
fn finding_36_msgpack_trailing_bytes() {
    assert_finding(36);
}

#[test]
fn finding_37_msgpack_binary_type() {
    assert_finding(37);
}

#[test]
fn finding_38_msgpack_error_diagnostics() {
    assert_finding(38);
}

#[test]
fn msgpack_negative_int_boundaries_match_c() {
    let inputs: Vec<String> = [
        "a=-31",
        "a=-32",
        "a=-127",
        "a=-128",
        "a=-129",
        "a=-32767",
        "a=-32768",
        "a=-32769",
        "a=-2147483647",
        "a=-2147483648",
        "a=-2147483649",
        "a=-9223372036854775808",
    ]
    .iter()
    .map(|s| hex(s.as_bytes()))
    .collect();
    let expected = run_c_oracle(&inputs);
    for (input, c_line) in inputs.iter().zip(&expected) {
        let r_line = run_rust_hex(input);
        assert_eq!(&r_line, c_line, "input={input}: C={c_line} Rust={r_line}");
    }
}

#[test]
fn msgpack_deep_nesting_is_an_error_not_a_stack_overflow() {
    // Depth near MAX_DEPTH needs more than the 2 MiB test-thread stack in debug builds.
    std::thread::Builder::new()
        .name("msgpack_deep_nesting".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let mut deep = vec![0x91u8; 200_000];
            deep.push(0xc0);
            let err = libucl_rs::msgpack::parse_msgpack(&deep).expect_err("200k nested arrays");
            assert!(err.message.contains("nesting too deep"), "{}", err.message);
            assert!(libucl_rs::msgpack::decode_value(&deep).is_none());

            let mut ok = vec![0x91u8; 1000];
            ok.push(0xc0);
            let obj = libucl_rs::msgpack::parse_msgpack(&ok).expect("1000 levels parse");
            let c_line = common::run_c_oracle_mp2(&[hex(&ok)])
                .pop()
                .expect("oracle !mp2 line");
            let r_line = common::run_rust_mp2(&ok);
            assert_eq!(r_line, c_line, "1000-level nested msgpack differs from C");
            assert!(!emit_msgpack(&obj).is_empty());
            assert!(libucl_rs::msgpack::decode_value(&ok).is_some());
        })
        .expect("spawn 8 MiB thread")
        .join()
        .expect("msgpack deep nesting thread panicked");
}

#[test]
fn msgpack_huge_declared_length_does_not_preallocate() {
    let data = [0xdd, 0xff, 0xff, 0xff, 0xff];
    assert!(libucl_rs::msgpack::decode_value(&data).is_none());
    assert!(libucl_rs::msgpack::parse_msgpack(&data).is_err());
    let map = [0xdf, 0xff, 0xff, 0xff, 0xff];
    assert!(libucl_rs::msgpack::decode_value(&map).is_none());
    assert!(libucl_rs::msgpack::parse_msgpack(&map).is_err());
}
