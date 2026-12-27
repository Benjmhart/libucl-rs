//! Speed comparison: Rust port vs the C oracle, release build, 3 input sizes.
//!
//! Times parsing plus the CONFIG and JSON emitters for a tiny, a medium and a
//! large UCL input, reporting the best of 5 iterations in nanoseconds for both
//! the Rust port and the C oracle (`--bench` mode). The printed table is
//! mirrored in PORTING.md.

#![cfg(feature = "c-oracle")]
#![forbid(unsafe_code)]

mod common;

use common::oracle_path;
use libucl_rs::emitter::{emit_config_root, emit_json};
use libucl_rs::parser::Parser;
use std::hint::black_box;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

const ITERS: usize = 5;

/// Three deterministic UCL inputs of increasing size.
fn bench_inputs() -> Vec<(&'static str, String)> {
    let mut tiny = String::new();
    for i in 0..20 {
        tiny.push_str(&format!("key{i} = \"value{i}\";\n"));
    }

    let mut medium = String::new();
    medium.push_str("server {\n");
    for i in 0..500 {
        medium.push_str(&format!(
            "    host{i} = {{ address = \"10.0.0.{}\"; port = {}; }}\n",
            i,
            i % 65535 + 1
        ));
        medium.push_str(&format!(
            "    ports{i} = [{}, {}, {}, {}];\n",
            i,
            i + 1,
            i + 2,
            i + 3
        ));
    }
    medium.push_str("}\n");

    let mut large = String::new();
    large.push_str("nums = [");
    for i in 0..100_000 {
        if i > 0 {
            large.push(',');
        }
        large.push_str(&i.to_string());
    }
    large.push_str("];\n");

    vec![("tiny", tiny), ("medium", medium), ("large", large)]
}

/// Best of `ITERS` timings of `f`, in nanoseconds.
fn best_ns<F: FnMut()>(mut f: F) -> u128 {
    let mut best = u128::MAX;
    for _ in 0..ITERS {
        let start = Instant::now();
        f();
        let elapsed = start.elapsed().as_nanos();
        if elapsed < best {
            best = elapsed;
        }
    }
    best
}

/// Parse `input` once and return the object, then time CONFIG and JSON emit.
fn rust_emit_ns(input: &[u8]) -> (u128, u128) {
    let mut parser = Parser::new(true, true);
    let obj = parser
        .parse(input)
        .expect("speed input must parse into the Rust port");
    let config_ns = best_ns(|| {
        let out = emit_config_root(&obj);
        black_box(out);
    });
    let json_ns = best_ns(|| {
        let out = emit_json(&obj);
        black_box(out);
    });
    (config_ns, json_ns)
}

fn rust_parse_ns(input: &[u8]) -> u128 {
    best_ns(|| {
        let mut parser = Parser::new(true, true);
        let obj = parser
            .parse(input)
            .expect("speed input must parse into the Rust port");
        black_box(obj);
    })
}

/// Run the C oracle in --bench mode on `input`; returns (parse_ns, config_ns, json_ns).
/// The oracle reads all of stdin as one document, so multi-line inputs are fine here.
fn c_bench_ns(input: &[u8]) -> (u128, u128, u128) {
    let binary = oracle_path();
    let mut child = Command::new(binary)
        .arg("--bench")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to launch the C oracle in bench mode");
    {
        let mut stdin = child.stdin.take().expect("oracle stdin");
        stdin.write_all(input).expect("writing oracle bench input");
    }
    let output = child
        .wait_with_output()
        .expect("failed to wait on the C oracle bench");
    assert!(
        output.status.success(),
        "C oracle bench failed for {} bytes: {:?}",
        input.len(),
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Expected line: parse_ns=<n> config_ns=<n> json_ns=<n> iterations=5 bytes=<n>
    let mut parse_ns = None;
    let mut config_ns = None;
    let mut json_ns = None;
    for token in stdout.split_ascii_whitespace() {
        if let Some(rest) = token.strip_prefix("parse_ns=") {
            parse_ns = Some(rest.parse().expect("invalid parse_ns"));
        } else if let Some(rest) = token.strip_prefix("config_ns=") {
            config_ns = Some(rest.parse().expect("invalid config_ns"));
        } else if let Some(rest) = token.strip_prefix("json_ns=") {
            json_ns = Some(rest.parse().expect("invalid json_ns"));
        }
    }
    (
        parse_ns.expect("missing parse_ns in C oracle bench output"),
        config_ns.expect("missing config_ns in C oracle bench output"),
        json_ns.expect("missing json_ns in C oracle bench output"),
    )
}

#[test]
fn speed_rust_vs_c() {
    println!("speed: Rust vs C, release, best of {ITERS} iterations, nanoseconds");
    println!(
        "  {:<8} {:>8}  {:>13} {:>13}  {:>15} {:>15}  {:>14} {:>14}",
        "input", "bytes", "rust_parse", "c_parse", "rust_config", "c_config", "rust_json", "c_json",
    );
    for (name, input) in bench_inputs() {
        let bytes = input.len();
        let rust_parse = rust_parse_ns(input.as_bytes());
        let (rust_config, rust_json) = rust_emit_ns(input.as_bytes());
        let (c_parse, c_config, c_json) = c_bench_ns(input.as_bytes());
        if name != "large" {
            let h = common::hex(input.as_bytes());
            let c_line = common::run_c_oracle(std::slice::from_ref(&h))
                .pop()
                .expect("oracle line");
            let r_line = common::run_rust_hex(&h);
            assert_eq!(r_line, c_line, "speed input {name} differs from C oracle");
        } else {
            let mut parser = Parser::new(true, true);
            let obj = parser.parse(input.as_bytes()).expect("large parses");
            let cfg = libucl_rs::emitter::emit_config_bytes(&obj);
            let json = libucl_rs::emitter::emit_json_bytes(&obj);
            let c_line = common::run_c_oracle(&[common::hex(input.as_bytes())])
                .pop()
                .expect("oracle line");
            let fields: Vec<&str> = c_line.split(' ').collect();
            assert_eq!(fields.len(), 6);
            assert_eq!(fields[0], "OK");
            assert_eq!(common::hex(&cfg), fields[1], "large CONFIG differs from C");
            assert_eq!(common::hex(&json), fields[2], "large JSON differs from C");
        }
        println!(
            "  {:<8} {:>8}  {:>13} {:>13}  {:>15} {:>15}  {:>14} {:>14}",
            name, bytes, rust_parse, c_parse, rust_config, c_config, rust_json, c_json,
        );
    }
}
