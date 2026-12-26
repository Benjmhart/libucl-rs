//! Fixed-seed differential generator: 50,000+ generated UCL documents plus
//! truncated and bit-flipped variants of each, compared against the C oracle
//! through every emitter.
//!
//! The seed is printed in the normal output and in every failure message, so a
//! failing document can be reproduced by re-running with that seed.

#![cfg(feature = "c-oracle")]
#![forbid(unsafe_code)]

mod common;

use common::{run_c_oracle, run_rust_hex};

const SEED: u64 = 0x5eed_5eed_5eed_5eed;
const DOCS: usize = 50_000;

/// Deterministic SplitMix64 generator (no external dependencies).
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

fn gen_plain_scalar(rng: &mut Rng, out: &mut String) {
    match rng.below(10) {
        0 => out.push_str("null"),
        1 => out.push_str(if rng.below(2) == 0 { "true" } else { "false" }),
        2 => out.push_str(&format!("{}", (rng.next_u64() as i64) >> rng.below(40))),
        3 => out.push_str(&format!("-{}", (rng.next_u64() as i64) >> rng.below(40))),
        4 => out.push_str(&format!("{}.{}", rng.below(1000), rng.below(1000))),
        5 => out.push_str(&format!(
            "{}e{}",
            rng.below(1000),
            rng.below(20) as i64 - 10
        )),
        6 => out.push_str(&format!("0x{:x}", rng.next_u64() & 0xffff)),
        7 => out.push_str(&format!("{}k", rng.below(1000))),
        8 => out.push_str(&format!("{}ms", rng.below(1000))),
        _ => out.push_str(&format!("{}min", rng.below(60))),
    }
}

fn gen_string(rng: &mut Rng, out: &mut String) {
    let quoted = rng.below(2) == 0;
    let quote = if quoted { '"' } else { '\'' };
    out.push(quote);
    let len = rng.below(24) as usize;
    for _ in 0..len {
        match rng.below(16) {
            0 => out.push('\\'),
            1 => out.push('n'),
            2 => out.push('t'),
            3 => out.push('"'),
            4 => out.push('\''),
            5 => out.push_str("\\n"),
            6 => out.push_str("\\u0041"),
            7 => out.push_str("\\x41"),
            _ => {
                let c = (b'a' + rng.below(26) as u8) as char;
                out.push(c);
            }
        }
    }
    out.push(quote);
}

fn gen_value(rng: &mut Rng, depth: usize, out: &mut String) {
    if depth == 0 || rng.below(4) == 0 {
        match rng.below(3) {
            0 => gen_plain_scalar(rng, out),
            1 => gen_string(rng, out),
            _ => {
                out.push_str("<<");
                out.push('E');
                out.push_str("OD");
                out.push('\n');
                out.push_str("gen\nline\n");
                out.push_str("EOD");
            }
        }
        return;
    }
    match rng.below(2) {
        0 => {
            out.push('{');
            let n = rng.below(4) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push(';');
                }
                let key = format!("key{}", rng.below(20));
                out.push_str(&key);
                if rng.below(2) == 0 {
                    out.push_str(" = ");
                } else {
                    out.push_str(": ");
                }
                gen_value(rng, depth - 1, out);
            }
            out.push('}');
        }
        _ => {
            out.push('[');
            let n = rng.below(4) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                gen_value(rng, depth - 1, out);
            }
            out.push(']');
        }
    }
}

fn gen_document(rng: &mut Rng) -> Vec<u8> {
    let mut out = String::new();
    match rng.below(4) {
        0 => {
            out.push('{');
            let n = rng.below(6) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push('\n');
                }
                let key = format!("key{}", rng.below(20));
                out.push_str(&key);
                if rng.below(2) == 0 {
                    out.push_str(" = ");
                } else {
                    out.push_str(": ");
                }
                gen_value(rng, 3, &mut out);
                out.push(';');
            }
            out.push('}');
        }
        1 => {
            let n = rng.below(8) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push('\n');
                }
                let key = format!("k{}", rng.below(10));
                out.push_str(&key);
                out.push_str(" = ");
                gen_value(rng, 2, &mut out);
                out.push(';');
            }
        }
        2 => {
            out.push('[');
            let n = rng.below(5) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                gen_value(rng, 2, &mut out);
            }
            out.push(']');
        }
        _ => {
            let n = rng.below(4) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push('\n');
                }
                let key = format!("key{}", rng.below(6));
                out.push_str(&key);
                out.push_str(" = ");
                out.push_str("\"value ");
                out.push_str(&format!("{}", i));
                out.push('"');
                out.push(';');
            }
        }
    }
    out.into_bytes()
}

fn truncated(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    if data.is_empty() {
        return data.to_vec();
    }
    let cut = rng.below(data.len() as u64 + 1) as usize;
    data[..cut].to_vec()
}

fn bit_flipped(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    if data.is_empty() {
        return data.to_vec();
    }
    let mut out = data.to_vec();
    let idx = rng.below(out.len() as u64) as usize;
    let bit = 1u8 << rng.below(8);
    out[idx] ^= bit;
    out
}

#[test]
fn generated_documents_match_c() {
    let mut rng = Rng(SEED);
    let mut inputs: Vec<Vec<u8>> = Vec::with_capacity(DOCS * 3);
    for _ in 0..DOCS {
        let doc = gen_document(&mut rng);
        inputs.push(truncated(&doc, &mut rng));
        inputs.push(bit_flipped(&doc, &mut rng));
        inputs.push(doc);
    }

    let hexes: Vec<String> = inputs.iter().map(|data| common::hex(data)).collect();
    let expected = run_c_oracle(&hexes);

    let mut divergences = 0usize;
    for (input, c_line) in inputs.iter().zip(&expected) {
        let r_line = run_rust_hex(&common::hex(input));
        if r_line != *c_line {
            divergences += 1;
            if divergences <= 10 {
                eprintln!(
                    "generator divergence (seed={SEED})\ninput={}\nC={}\nRust={}",
                    common::hex(input),
                    c_line,
                    r_line
                );
            }
        }
    }

    println!(
        "generator docs={DOCS} variants={} divergences={divergences} seed={SEED}",
        inputs.len()
    );
    assert_eq!(
        divergences, 0,
        "generator found {divergences} divergences (seed={SEED}); first 10 listed above"
    );
}
