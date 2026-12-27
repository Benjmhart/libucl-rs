//! Fixed-seed differential fuzz test suite across every public entry point
//! mirrored from libucl 0.9.4.
//!
//! Runs >= 50,000 deterministic structured and mutated inputs (UCL parsing
//! under multiple flag/variable configurations, MessagePack decoding, UCL ->
//! MessagePack round trips, `lookup_path`, `Object::from_string_common`, float
//! formatting, deep nesting, and boundary sizes) against the C oracle.
//!
//! Every failure prints the fixed `SEED` and the exact reproducing input hex.

#![cfg(feature = "c-oracle")]
#![forbid(unsafe_code)]
#![allow(clippy::approx_constant)]

mod common;

use common::{
    FlagSpec, hex, run_c_oracle, run_c_oracle_emit_float, run_c_oracle_flags, run_c_oracle_fromstr,
    run_c_oracle_lookup, run_c_oracle_mp2, run_c_oracle_roundtrip, run_rust_flags, run_rust_mp2,
    run_rust_roundtrip_hex, rust_tree,
};
use libucl_rs::emitter::{
    emit_config_bytes, emit_json_bytes, emit_json_compact_bytes, emit_msgpack, emit_yaml_bytes,
};
use libucl_rs::msgpack::parse_msgpack;
use libucl_rs::object::{Float, Map, Object, lookup_path};
use libucl_rs::parser::Parser;
use std::time::{Duration, Instant};

const SEED: u64 = 0x0064_a4d1_7f00_5eed;
const CHUNK: usize = 5_000;
const PER_INPUT_LIMIT: Duration = Duration::from_secs(1);

const UCL_CASES: usize = 36_000;
const MSGPACK_CASES: usize = 15_000;
const ROUNDTRIP_CASES: usize = 5_000;
const LOOKUP_CASES: usize = 5_000;
const FROMSTR_CASES: usize = 5_000;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn coin(&mut self) -> bool {
        self.next_u64() & 1 == 0
    }
}

fn push_ucl_key(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(10) {
        0 => out.extend_from_slice(b"a"),
        1 => out.extend_from_slice(b"A"),
        2 => out.extend_from_slice(br#""\u0041""#),
        3 => out.extend_from_slice(b"\"key with space\""),
        4 => out.extend_from_slice(b"\"k\\n1\""),
        5 => out.extend_from_slice(b"\"$ABI\""),
        6 => out.extend_from_slice(b"\"\""),
        7 => out.extend_from_slice(format!("k{}", rng.below(8)).as_bytes()),
        8 => out.extend_from_slice(format!("Key{}", rng.below(4)).as_bytes()),
        _ => {
            out.push(0xc3);
            out.push(0xa9);
        }
    }
}

fn push_ucl_scalar(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(16) {
        0 => out.extend_from_slice(b"null"),
        1 => {
            let b: &[&[u8]] = &[b"true", b"false", b"YES", b"no", b"On", b"OFF"];
            out.extend_from_slice(b[rng.below(b.len())]);
        }
        2 => {
            let nums: &[&[u8]] = &[
                b"0",
                b"-0",
                b"1",
                b"-1",
                b"-31",
                b"-32",
                b"-128",
                b"-32768",
                b"-2147483648",
                b"2147483647",
                b"9223372036854775807",
                b"-9223372036854775808",
                b"99999999999999999999999",
            ];
            out.extend_from_slice(nums[rng.below(nums.len())]);
        }
        3 => {
            let hexes: &[&[u8]] = &[
                b"0x0",
                b"0x1a",
                b"-0x1",
                b"-0x80",
                b"0XFF",
                b"0xr",
                b"0x7fffffffffffffff",
                b"0x8000000000000000",
                b"0x1.2",
            ];
            out.extend_from_slice(hexes[rng.below(hexes.len())]);
        }
        4 => {
            let floats: &[&[u8]] = &[
                b"0.0",
                b"-0.0",
                b"0.1",
                b"1.0",
                b"1.00000005",
                b"1.0000002",
                b"2.5",
                b"3.14",
                b"1e-5",
                b"1e-10",
                b"1e20",
                b"1e-308",
                b"1e308",
                b"1e-320",
                b"1e400",
                b"1e+",
                b"1e",
                b"1..2",
                b"2147483647.0",
                b"2147483648.0",
                b"-2147483648.0",
                b"nan",
                b"inf",
                b"-inf",
            ];
            out.extend_from_slice(floats[rng.below(floats.len())]);
        }
        5 => {
            let suf: &[&[u8]] = &[
                b"k", b"K", b"kb", b"KB", b"m", b"mb", b"g", b"gb", b"ms", b"MS", b"s", b"S",
                b"min", b"MIN", b"h", b"d", b"w", b"y", b"b", b"xyz", b"ks", b"gs",
            ];
            let n = rng.below(100);
            out.extend_from_slice(n.to_string().as_bytes());
            out.extend_from_slice(suf[rng.below(suf.len())]);
        }
        6 => {
            out.push(b'"');
            let n = rng.below(20);
            for _ in 0..n {
                match rng.below(18) {
                    0 => out.extend_from_slice(b"\\n"),
                    1 => out.extend_from_slice(b"\\r"),
                    2 => out.extend_from_slice(b"\\t"),
                    3 => out.extend_from_slice(b"\\b"),
                    4 => out.extend_from_slice(b"\\f"),
                    5 => out.extend_from_slice(b"\\\\"),
                    6 => out.extend_from_slice(b"\\\""),
                    7 => out.extend_from_slice(b"\\u0041"),
                    8 => out.extend_from_slice(b"\\u0000"),
                    9 => out.extend_from_slice(b"\\u03b4"),
                    10 => out.extend_from_slice(b"\\u000b"),
                    11 => out.extend_from_slice(b"\\x41"),
                    12 => out.extend_from_slice(b"$ABI"),
                    13 => out.extend_from_slice(b"${AB}"),
                    14 => out.extend_from_slice(b"$$A"),
                    15 => out.extend_from_slice(b"$MISSING"),
                    _ => out.push(b'a' + rng.below(26) as u8),
                }
            }
            out.push(b'"');
        }
        7 => {
            out.push(b'\'');
            let n = rng.below(16);
            for _ in 0..n {
                match rng.below(10) {
                    0 => out.extend_from_slice(b"\\'"),
                    1 => out.extend_from_slice(b"\\\\"),
                    2 => out.extend_from_slice(b"\\n"),
                    3 => out.extend_from_slice(b"\\\n"),
                    4 => out.extend_from_slice(b"\\\r\n"),
                    5 => out.extend_from_slice(b"$ABI"),
                    _ => out.push(b'a' + rng.below(26) as u8),
                }
            }
            out.push(b'\'');
        }
        8 => {
            let term = if rng.coin() { b"EOD" } else { b"END" };
            out.extend_from_slice(b"<<");
            out.extend_from_slice(term);
            out.push(b'\n');
            let lines = rng.below(4);
            for _ in 0..lines {
                match rng.below(4) {
                    0 => out.extend_from_slice(b"line $ABI ${A}\n"),
                    1 => out.extend_from_slice(b"EODx\n"),
                    2 => out.extend_from_slice(b"hello world\n"),
                    _ => out.push(b'\n'),
                }
            }
            out.extend_from_slice(term);
        }
        9 => {
            let unq: &[&[u8]] = &[
                b"hello",
                b"hello world",
                b"a[b]c",
                b"a{b}c",
                b"foo\\bar",
                b"$ABI",
                b"${ABI}",
                b"$$ABI",
                b"${A}z",
                b"a\\ ",
                b"123abc",
                b"<foo>",
                b"<<",
            ];
            out.extend_from_slice(unq[rng.below(unq.len())]);
        }
        10 => out.extend_from_slice(b"\"\""),
        11 => out.extend_from_slice(b"''"),
        12 => {
            let big = (rng.next_u64() as i64) >> rng.below(48);
            out.extend_from_slice(big.to_string().as_bytes());
        }
        13 => {
            let n = 1 + rng.below(4);
            out.push(b'[');
            for i in 0..n {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(i.to_string().as_bytes());
            }
            out.push(b']');
        }
        14 => {
            out.push(b'"');
            out.extend(std::iter::repeat_n(b'x', 82));
            out.push(b'"');
        }
        _ => out.extend_from_slice(b"\"a\\u00e9\""),
    }
}

fn push_ucl_comment(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(4) {
        0 => out.extend_from_slice(b"# comment\n"),
        1 => out.extend_from_slice(b"/* c */"),
        2 => out.extend_from_slice(b"/* outer /* inner */ end */"),
        _ => out.extend_from_slice(b"/* \"*/\" */"),
    }
}

fn push_ucl_value(rng: &mut Rng, depth: usize, out: &mut Vec<u8>) {
    if depth == 0 || rng.below(3) != 0 {
        push_ucl_scalar(rng, out);
        return;
    }
    if rng.coin() {
        out.push(b'{');
        let n = rng.below(4);
        for i in 0..n {
            if i > 0 {
                out.push(if rng.coin() { b';' } else { b'\n' });
            }
            if rng.below(8) == 0 {
                push_ucl_comment(rng, out);
            }
            push_ucl_key(rng, out);
            match rng.below(4) {
                0 => out.extend_from_slice(b" = "),
                1 => out.extend_from_slice(b": "),
                2 => {
                    out.push(b' ');
                    push_ucl_key(rng, out);
                    out.push(b' ');
                    out.push(b'{');
                    push_ucl_key(rng, out);
                    out.extend_from_slice(b" = 1}");
                    continue;
                }
                _ => out.push(b' '),
            }
            push_ucl_value(rng, depth - 1, out);
        }
        out.push(b'}');
    } else {
        out.push(b'[');
        let n = rng.below(4);
        for i in 0..n {
            if i > 0 {
                out.push(if rng.coin() { b',' } else { b';' });
            }
            push_ucl_value(rng, depth - 1, out);
        }
        out.push(b']');
    }
}

fn gen_ucl_doc(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    if rng.below(8) == 0 {
        push_ucl_comment(rng, &mut out);
    }
    match rng.below(6) {
        0 => {
            out.push(b'{');
            let n = rng.below(6);
            for i in 0..n {
                if i > 0 {
                    out.push(b';');
                }
                push_ucl_key(rng, &mut out);
                out.extend_from_slice(if rng.coin() { b" = " } else { b": " });
                push_ucl_value(rng, 2, &mut out);
            }
            out.push(b'}');
        }
        1 => {
            let n = rng.below(6);
            for i in 0..n {
                if i > 0 {
                    out.push(b'\n');
                }
                push_ucl_key(rng, &mut out);
                out.extend_from_slice(b" = ");
                push_ucl_value(rng, 2, &mut out);
                out.push(b';');
            }
        }
        2 => {
            out.push(b'[');
            let n = rng.below(5);
            for i in 0..n {
                if i > 0 {
                    out.push(b',');
                }
                push_ucl_value(rng, 2, &mut out);
            }
            out.push(b']');
        }
        3 => {
            push_ucl_key(rng, &mut out);
            out.push(b' ');
            push_ucl_key(rng, &mut out);
            out.extend_from_slice(b" { ");
            push_ucl_key(rng, &mut out);
            out.extend_from_slice(b" = ");
            push_ucl_scalar(rng, &mut out);
            out.extend_from_slice(b" }");
        }
        4 => {
            let edge: &[&[u8]] = &[
                b"",
                b" ",
                b"{}",
                b"[]",
                b".unknown 1",
                b"a = 1\r\nb = 2\r\n",
                b"\xef\xbb\xbfa = 1;",
                b"\xff = \xfe;",
                b"\"a\" = 1; a = 2;",
                b"a = 1; \"A\" = 2;",
                b"a = 1; b = 2; a = 3;",
                b"a = [1]; a = 2;",
                b"a = 1; a = [2];",
                b"a = <<EOD\n\nEOD\n",
                b"a = 1; /* unterminated",
                b"a = \"unterminated",
                b"a = 'unterminated",
                b"a = 1; } extra",
            ];
            out.extend_from_slice(edge[rng.below(edge.len())]);
        }
        _ => {
            let n = 1 + rng.below(12);
            for _ in 0..n {
                out.push(rng.below(256) as u8);
            }
        }
    }
    out
}

fn mutate_bytes(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    if base.is_empty() {
        return vec![rng.below(256) as u8];
    }
    let mut out = base.to_vec();
    match rng.below(5) {
        0 => {
            let cut = rng.below(out.len() + 1);
            out.truncate(cut);
        }
        1 => {
            let idx = rng.below(out.len());
            out[idx] ^= 1u8 << rng.below(8);
        }
        2 => {
            let flips = 1 + rng.below(3);
            for _ in 0..flips {
                let idx = rng.below(out.len());
                out[idx] = rng.below(256) as u8;
            }
        }
        3 => {
            let idx = rng.below(out.len() + 1);
            let special = [0x00u8, 0x0b, 0x0c, 0x0d, 0x1f, 0x7f, 0x80, 0xfe, 0xff];
            out.insert(idx, special[rng.below(special.len())]);
        }
        _ => {
            let idx = rng.below(out.len());
            out.remove(idx);
        }
    }
    out
}

fn gen_mp_key(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(6) {
        0 => {
            out.push(0xa1);
            out.push(b'a' + rng.below(6) as u8);
        }
        1 => {
            let len = 1 + rng.below(31);
            out.push(0xa0 | len as u8);
            out.extend((0..len).map(|i| b'a' + (i % 26) as u8));
        }
        2 => {
            let len = 32 + rng.below(8);
            out.push(0xd9);
            out.push(len as u8);
            out.extend(std::iter::repeat_n(b'k', len));
        }
        3 => {
            out.push(0xc4);
            out.push(2);
            out.extend_from_slice(b"bk");
        }
        4 => {
            out.push(0xa1);
            out.push(b'A');
        }
        _ => {
            out.push(0xa0); // empty key (error case)
        }
    }
}

fn push_mp_scalar(rng: &mut Rng, out: &mut Vec<u8>) {
    match rng.below(18) {
        0 => out.push(0xc0), // nil
        1 => out.push(0xc2), // false
        2 => out.push(0xc3), // true
        3 => out.push(rng.below(0x80) as u8),
        4 => out.push(0xe0 | rng.below(32) as u8),
        5 => out.extend_from_slice(&[0xcc, rng.below(256) as u8]),
        6 => {
            out.push(0xcd);
            out.extend_from_slice(&(rng.next_u64() as u16).to_be_bytes());
        }
        7 => {
            out.push(0xce);
            out.extend_from_slice(&(rng.next_u64() as u32).to_be_bytes());
        }
        8 => {
            out.push(0xcf);
            out.extend_from_slice(&rng.next_u64().to_be_bytes());
        }
        9 => {
            let vals = [-128i8, -127, -33, -32, -31, -1, 0, 127];
            out.extend_from_slice(&[0xd0, vals[rng.below(vals.len())] as u8]);
        }
        10 => {
            out.push(0xd1);
            let vals = [-32768i16, -32767, -129, -128, 32767];
            out.extend_from_slice(&vals[rng.below(vals.len())].to_be_bytes());
        }
        11 => {
            out.push(0xd2);
            let vals = [i32::MIN, -32769, -32768, 0, i32::MAX];
            out.extend_from_slice(&vals[rng.below(vals.len())].to_be_bytes());
        }
        12 => {
            out.push(0xd3);
            let vals = [i64::MIN, -2147483649, -2147483648, 0, i64::MAX];
            out.extend_from_slice(&vals[rng.below(vals.len())].to_be_bytes());
        }
        13 => {
            out.push(0xca);
            let vals: &[f32] = &[
                0.0,
                -0.0,
                1.5,
                -2.5,
                f32::MIN_POSITIVE,
                f32::INFINITY,
                f32::NEG_INFINITY,
                f32::NAN,
            ];
            out.extend_from_slice(&vals[rng.below(vals.len())].to_be_bytes());
        }
        14 => {
            out.push(0xcb);
            let vals: &[f64] = &[
                0.0,
                -0.0,
                0.1,
                1.00000005,
                1e-308,
                f64::MIN_POSITIVE,
                f64::MAX,
                f64::INFINITY,
                f64::NEG_INFINITY,
                f64::NAN,
            ];
            out.extend_from_slice(&vals[rng.below(vals.len())].to_be_bytes());
        }
        15 => {
            let len = rng.below(32);
            out.push(0xa0 | len as u8);
            out.extend((0..len).map(|_| rng.below(256) as u8));
        }
        16 => {
            let len = rng.below(40);
            out.push(0xd9);
            out.push(len as u8);
            out.extend((0..len).map(|_| b's'));
        }
        _ => {
            let len = rng.below(20);
            out.push(0xc4);
            out.push(len as u8);
            out.extend((0..len).map(|i| i as u8));
        }
    }
}

fn push_mp_value(rng: &mut Rng, depth: usize, out: &mut Vec<u8>) {
    if depth == 0 || rng.below(3) != 0 {
        push_mp_scalar(rng, out);
        return;
    }
    if rng.coin() {
        let n = rng.below(4);
        if rng.below(6) == 0 {
            out.push(0xde);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            out.push(0x80 | n as u8);
        }
        for _ in 0..n {
            gen_mp_key(rng, out);
            push_mp_value(rng, depth - 1, out);
        }
    } else {
        let n = rng.below(4);
        if rng.below(6) == 0 {
            out.push(0xdc);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            out.push(0x90 | n as u8);
        }
        for _ in 0..n {
            push_mp_value(rng, depth - 1, out);
        }
    }
}

fn gen_mp_doc(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    match rng.below(8) {
        0..=4 => {
            let n = rng.below(5);
            out.push(0x80 | n as u8);
            for _ in 0..n {
                gen_mp_key(rng, &mut out);
                push_mp_value(rng, 2, &mut out);
            }
        }
        5 => {
            let n = rng.below(5);
            out.push(0x90 | n as u8);
            for _ in 0..n {
                push_mp_value(rng, 2, &mut out);
            }
        }
        6 => {
            let edges: &[&[u8]] = &[
                b"",
                &[0xc1],
                &[0x01],
                &[0x80],
                &[0x90],
                &[0xdd, 0xff, 0xff, 0xff, 0xff],
                &[0xdf, 0xff, 0xff, 0xff, 0xff],
                &[0x81, 0xa1, b'a', 0xdb, 0xff, 0xff, 0xff, 0xff],
                &[0x81, 0xa1, b'a', 0xc6, 0xff, 0xff, 0xff, 0xff],
                &[0x81, 0xa1, b'a', 0xc5, 0xff, 0xff],
                &[0x81, 0xa1, b'a', 0xda, 0xff, 0xff],
                &[0x81, 0xa1, b'a', 0x01, 0x00],
                &[0x81, 0xa1, b'a'],
            ];
            out.extend_from_slice(edges[rng.below(edges.len())]);
        }
        _ => {
            out.push(0x81);
            gen_mp_key(rng, &mut out);
            push_mp_scalar(rng, &mut out);
            out.push(0x00); // trailing byte
        }
    }
    out
}

/// Filter MessagePack marker range handled separately.
fn is_mp_ext_marker(b: u8) -> bool {
    matches!(b, 0xc7..=0xc9 | 0xd4..=0xd8)
}

fn contains_mp_ext(data: &[u8]) -> bool {
    data.iter().any(|&b| is_mp_ext_marker(b))
}

/// When `disable_macro` is false, exclude non-UTF-8 macro names and built-in
/// file/include macros from the differential batch (macros are out of scope
/// and `UclError.message` is UTF-8 `String`).
fn is_out_of_scope_macro_input(doc: &[u8]) -> bool {
    if doc.contains(&b'.') {
        let lower = doc.to_ascii_lowercase();
        if lower
            .windows(4)
            .any(|w| w == b".inc" || w == b".pri" || w == b".loa" || w == b".inh" || w == b".try")
            || doc.iter().any(|&b| b >= 0x80 || b == 0)
        {
            return true;
        }
    }
    false
}

#[test]
fn audit_differential_ucl_fuzz() {
    let mut rng = Rng(SEED);
    let vars: Vec<(&str, &str)> = vec![
        ("A", "alpha"),
        ("AB", "beta"),
        ("ABI", "unknown"),
        ("EMPTY", ""),
        ("DOLLAR", "$A"),
        ("VAR_1", "1"),
    ];
    let mut total = 0usize;
    let mut processed = 0usize;
    while processed < UCL_CASES {
        let batch = (UCL_CASES - processed).min(CHUNK);
        let mut specs: Vec<FlagSpec<'_>> = Vec::with_capacity(batch);
        let mut meta: Vec<(bool, bool, Vec<u8>)> = Vec::with_capacity(batch);
        while meta.len() < batch {
            let doc = if rng.coin() {
                gen_ucl_doc(&mut rng)
            } else {
                let base = gen_ucl_doc(&mut rng);
                mutate_bytes(&mut rng, &base)
            };
            let (dm, lc) = match rng.below(4) {
                0 => (true, true),
                1 => (true, false),
                2 => (false, true),
                _ => (false, false),
            };
            if !dm && is_out_of_scope_macro_input(&doc) {
                continue;
            }
            let v = if dm { vec![] } else { vars.clone() };
            specs.push((dm, lc, v, hex(&doc)));
            meta.push((dm, lc, doc));
        }
        let expected = run_c_oracle_flags(&specs);
        for ((dm, lc, doc), c_line) in meta.iter().zip(&expected) {
            let v: &[(&str, &str)] = if *dm { &[] } else { &vars };
            let start = Instant::now();
            let r_line = run_rust_flags(*dm, *lc, v, doc);
            let elapsed = start.elapsed();
            assert!(
                elapsed <= PER_INPUT_LIMIT,
                "UCL hang seed={SEED:#x} dm={dm} lc={lc} input={} elapsed={elapsed:?}",
                hex(doc)
            );
            assert_eq!(
                &r_line,
                c_line,
                "UCL divergence seed={SEED:#x} dm={dm} lc={lc} input={}\nC={c_line}\nRust={r_line}",
                hex(doc)
            );
            total += 1;
        }
        processed += batch;
    }
    println!("audit-ucl-cases={total} seed={SEED:#x}");
}

#[test]
fn audit_differential_msgpack_fuzz() {
    let mut rng = Rng(SEED ^ 0xdead_beef);
    let mut total = 0usize;
    let mut processed = 0usize;
    while processed < MSGPACK_CASES {
        let batch = (MSGPACK_CASES - processed).min(CHUNK);
        let mut inputs: Vec<Vec<u8>> = Vec::with_capacity(batch);
        let mut hexes: Vec<String> = Vec::with_capacity(batch);
        while inputs.len() < batch {
            let mp = if rng.coin() {
                gen_mp_doc(&mut rng)
            } else {
                let base = gen_mp_doc(&mut rng);
                mutate_bytes(&mut rng, &base)
            };
            if contains_mp_ext(&mp) {
                continue;
            }
            hexes.push(hex(&mp));
            inputs.push(mp);
        }
        let expected = run_c_oracle_mp2(&hexes);
        for (mp, c_line) in inputs.iter().zip(&expected) {
            let start = Instant::now();
            let r_line = run_rust_mp2(mp);
            let elapsed = start.elapsed();
            assert!(
                elapsed <= PER_INPUT_LIMIT,
                "msgpack hang seed={SEED:#x} input={} elapsed={elapsed:?}",
                hex(mp)
            );
            assert_eq!(
                &r_line,
                c_line,
                "msgpack divergence seed={SEED:#x} input={}\nC={c_line}\nRust={r_line}",
                hex(mp)
            );
            total += 1;
        }
        processed += batch;
    }
    println!("audit-msgpack-cases={total} seed={SEED:#x}");
}

#[test]
fn audit_differential_lookup_path_fuzz() {
    let mut rng = Rng(SEED ^ 0x1111_2222);
    let doc = b"sec { x = 7; Arr = [10, 20, { y = 30; \"\\u005a\" = 40; }]; } a = 1; \"A\" = 2;"
        .as_slice();
    let parts: &[&str] = &[
        "", "sec", "SEC", "x", "X", "arr", "Arr", "0", "1", "2", "3", "-1", "+1", " 1", "1a", "y",
        "z", "Z", "a", "A", "missing",
    ];
    let mut queries = Vec::with_capacity(LOOKUP_CASES);
    let mut meta = Vec::with_capacity(LOOKUP_CASES);
    let doc_hex = hex(doc);
    for _ in 0..LOOKUP_CASES {
        let lc = rng.coin();
        let depth = rng.below(5);
        let mut path = String::new();
        for i in 0..depth {
            if i > 0 || rng.coin() {
                let dots = 1 + rng.below(3);
                for _ in 0..dots {
                    path.push('.');
                }
            }
            path.push_str(parts[rng.below(parts.len())]);
        }
        queries.push((lc, doc_hex.clone(), hex(path.as_bytes())));
        meta.push((lc, path));
    }
    let expected = run_c_oracle_lookup(&queries);
    let mut parser_lc = Parser::new(true, true);
    let obj_lc = parser_lc.parse(doc).expect("doc parses lc");
    let mut parser_cs = Parser::new(true, false);
    let obj_cs = parser_cs.parse(doc).expect("doc parses cs");
    for ((lc, path), c_line) in meta.iter().zip(&expected) {
        let obj = if *lc { &obj_lc } else { &obj_cs };
        let r_line = match lookup_path(obj, path) {
            Some(found) => format!("FOUND {}", rust_tree(found)),
            None => "NONE".to_string(),
        };
        assert_eq!(
            &r_line, c_line,
            "lookup_path divergence seed={SEED:#x} lc={lc} path={path:?}\nC={c_line}\nRust={r_line}"
        );
    }
    println!("audit-lookup-cases={LOOKUP_CASES} seed={SEED:#x}");
}

#[test]
fn audit_differential_from_string_common_fuzz() {
    let mut rng = Rng(SEED ^ 0x3333_4444);
    let alphabet: &[u8] = b"abc \t\n\r\x0b\x0c\x08\\\"'0123#;{}[]";
    let mut cases = Vec::with_capacity(FROMSTR_CASES);
    let mut meta = Vec::with_capacity(FROMSTR_CASES);
    for _ in 0..FROMSTR_CASES {
        let trim = rng.coin();
        let escape = rng.coin();
        let len = rng.below(40);
        let mut s = Vec::with_capacity(len);
        for _ in 0..len {
            if rng.below(20) == 0 {
                s.push(0x80 + rng.below(128) as u8);
            } else {
                s.push(alphabet[rng.below(alphabet.len())]);
            }
        }
        cases.push((trim, escape, hex(&s)));
        meta.push((trim, escape, s));
    }
    let expected = run_c_oracle_fromstr(&cases);
    for ((trim, escape, s), c_line) in meta.iter().zip(&expected) {
        let obj = Object::from_string_common(s, *trim, *escape);
        let mut map = Map::new();
        map.insert("k", obj.clone());
        let root = Object::Map(map);
        let r_line = format!(
            "OK {} {} {}",
            hex(obj.as_bytes().expect("string")),
            hex(&emit_config_bytes(&root)),
            hex(&emit_json_bytes(&root))
        );
        assert_eq!(
            &r_line,
            c_line,
            "from_string_common divergence seed={SEED:#x} trim={trim} escape={escape} input={}\nC={c_line}\nRust={r_line}",
            hex(s)
        );
    }
    println!("audit-fromstr-cases={FROMSTR_CASES} seed={SEED:#x}");
}

#[test]
fn audit_differential_roundtrip_fuzz() {
    let mut rng = Rng(SEED ^ 0x7777_8888);
    let mut hexes = Vec::with_capacity(ROUNDTRIP_CASES);
    for _ in 0..ROUNDTRIP_CASES {
        let doc = if rng.coin() {
            gen_ucl_doc(&mut rng)
        } else {
            let base = gen_ucl_doc(&mut rng);
            mutate_bytes(&mut rng, &base)
        };
        hexes.push(hex(&doc));
    }
    let expected = run_c_oracle_roundtrip(&hexes);
    for (h, c_line) in hexes.iter().zip(&expected) {
        let start = Instant::now();
        let r_line = run_rust_roundtrip_hex(h).unwrap_or_else(|e| e);
        assert!(start.elapsed() <= PER_INPUT_LIMIT);
        assert_eq!(
            &r_line, c_line,
            "roundtrip divergence seed={SEED:#x} input={h}\nC={c_line}\nRust={r_line}"
        );
    }
    println!("audit-roundtrip-cases={ROUNDTRIP_CASES} seed={SEED:#x}");
}

#[test]
fn audit_differential_single_bytes_floats_and_nesting() {
    // 1. All 256 single-byte UCL inputs.
    let ucl_single: Vec<FlagSpec<'_>> = (0u8..=255)
        .map(|b| (true, true, vec![], hex(&[b])))
        .collect();
    let c_ucl = run_c_oracle_flags(&ucl_single);
    for (b, c_line) in (0u8..=255).zip(&c_ucl) {
        let r_line = run_rust_flags(true, true, &[], &[b]);
        assert_eq!(
            &r_line, c_line,
            "single-byte UCL divergence b={b:#04x}\nC={c_line}\nRust={r_line}"
        );
    }

    // 2. All non-ext single-byte MessagePack inputs.
    let mp_bytes: Vec<u8> = (0u8..=255).filter(|&b| !is_mp_ext_marker(b)).collect();
    let mp_hexes: Vec<String> = mp_bytes.iter().map(|&b| hex(&[b])).collect();
    let c_mp = run_c_oracle_mp2(&mp_hexes);
    for (&b, c_line) in mp_bytes.iter().zip(&c_mp) {
        let r_line = run_rust_mp2(&[b]);
        assert_eq!(
            &r_line, c_line,
            "single-byte msgpack divergence b={b:#04x}\nC={c_line}\nRust={r_line}"
        );
    }

    // 3. Float formatting sweep.
    let mut rng = Rng(SEED ^ 0x5555_6666);
    let mut float_bits: Vec<u64> = vec![
        0.0_f64.to_bits(),
        (-0.0_f64).to_bits(),
        1.0_f64.to_bits(),
        (-1.0_f64).to_bits(),
        0.1_f64.to_bits(),
        3.14_f64.to_bits(),
        1e-8_f64.to_bits(),
        1e-7_f64.to_bits(),
        9.9e-8_f64.to_bits(),
        1.00000005_f64.to_bits(),
        1.0000001_f64.to_bits(),
        1.0000002_f64.to_bits(),
        (-1.00000005_f64).to_bits(),
        1e-5_f64.to_bits(),
        1e-4_f64.to_bits(),
        f64::MIN_POSITIVE.to_bits(),
        (-f64::MIN_POSITIVE).to_bits(),
        1e-320_f64.to_bits(),
        2147483647.0_f64.to_bits(),
        2147483648.0_f64.to_bits(),
        (-2147483648.0_f64).to_bits(),
        (-2147483649.0_f64).to_bits(),
        1e15_f64.to_bits(),
        1e20_f64.to_bits(),
        1e100_f64.to_bits(),
        f64::MAX.to_bits(),
        (-f64::MAX).to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        f64::NAN.to_bits(),
    ];
    for _ in 0..200 {
        let b = rng.next_u64();
        let f = f64::from_bits(b);
        if !f.is_nan() {
            float_bits.push(b);
        }
    }
    let c_floats = run_c_oracle_emit_float(&float_bits);
    for (&bits, c_line) in float_bits.iter().zip(&c_floats) {
        let mut map = Map::new();
        map.insert("k", Object::Float(Float::new(f64::from_bits(bits))));
        let root = Object::Map(map);
        let r_line = format!(
            "OK {} {} {} {} {}",
            hex(&emit_config_bytes(&root)),
            hex(&emit_json_bytes(&root)),
            hex(&emit_json_compact_bytes(&root)),
            hex(&emit_yaml_bytes(&root)),
            hex(&emit_msgpack(&root))
        );
        assert_eq!(
            &r_line,
            c_line,
            "float emit divergence bits={bits:016x} ({:?})\nC={c_line}\nRust={r_line}",
            f64::from_bits(bits)
        );
    }

    // 4. Deep nesting differential checks within MAX_DEPTH (1024).
    for depth in [1usize, 16, 64, 256, 512, 1000] {
        let mut ucl = vec![b'['; depth];
        ucl.push(b'1');
        ucl.extend(std::iter::repeat_n(b']', depth));
        let c_line = run_c_oracle_flags(&[(true, true, vec![], hex(&ucl))])
            .pop()
            .expect("oracle line");
        let r_line = run_rust_flags(true, true, &[], &ucl);
        assert_eq!(r_line, c_line, "deep UCL depth={depth} differs from C");

        let mut mp = vec![0x91u8; depth];
        mp.push(0xc0);
        let c_mp_line = run_c_oracle_mp2(&[hex(&mp)]).pop().expect("oracle line");
        let r_mp_line = run_rust_mp2(&mp);
        assert_eq!(
            r_mp_line, c_mp_line,
            "deep msgpack depth={depth} differs from C"
        );
    }

    // 5. Beyond MAX_DEPTH: Rust returns a clean error without stack overflow.
    for depth in [2_000usize, 100_000] {
        let mut ucl = vec![b'['; depth];
        ucl.push(b'1');
        ucl.extend(std::iter::repeat_n(b']', depth));
        let mut parser = Parser::new(true, true);
        assert!(parser.parse(&ucl).is_err(), "deep UCL depth={depth}");

        let mut mp = vec![0x91u8; depth];
        mp.push(0xc0);
        assert!(parse_msgpack(&mp).is_err(), "deep msgpack depth={depth}");
    }

    // 6. Large flat string & array (100 KB) match C within time limit.
    let big_str = format!("s = \"{}\";", "a".repeat(100_000)).into_bytes();
    let c_big = run_c_oracle(&[hex(&big_str)]).pop().expect("oracle line");
    let start = Instant::now();
    let r_big = common::run_rust_hex(&hex(&big_str));
    assert!(start.elapsed() <= PER_INPUT_LIMIT);
    assert_eq!(r_big, c_big, "100KB string differs from C");

    println!(
        "audit-edge-cases=256+{}ucl_mp+{}+12+2+1 seed={SEED:#x}",
        mp_bytes.len(),
        float_bits.len()
    );
}
