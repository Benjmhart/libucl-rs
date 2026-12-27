#![allow(dead_code)]

//! Common test infrastructure: drives the C oracle built by `build.rs` and
//! runs the Rust port over the same inputs for differential comparison.

use libucl_rs::emitter::{
    emit_config_bytes, emit_json_bytes, emit_json_compact_bytes, emit_msgpack, emit_yaml_bytes,
};
use libucl_rs::parser::Parser;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// Crate root, supplied by Cargo at runtime so a relocated checkout does not
/// depend on a path baked in at compile time.
pub fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .expect("CARGO_MANIFEST_DIR is set by Cargo when running tests")
}

pub fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

pub fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => panic!("invalid hex"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect()
}

/// Path to the C oracle compiled by `build.rs` from the unmodified upstream
/// sources. A missing binary is a hard failure, never a skipped test.
fn oracle_binary() -> &'static PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let configured = std::env::var_os("UCL_C_ORACLE")
            .map(PathBuf::from)
            .expect("UCL_C_ORACLE is not set; build with the default c-oracle feature");
        let path = if configured.is_absolute() {
            configured
        } else {
            manifest_dir().join(configured)
        };
        assert!(
            path.is_file(),
            "C oracle binary missing at {}; rebuild with the c-oracle feature enabled",
            path.display()
        );
        path
    })
}

pub fn run_c_oracle(inputs: &[String]) -> Vec<String> {
    let mut payload = String::new();
    for input in inputs {
        payload.push_str(input);
        payload.push('\n');
    }
    let binary = oracle_binary();
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to launch the C oracle");
    let mut stdin = child.stdin.take().expect("oracle stdin");
    let writer = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
    let output = child
        .wait_with_output()
        .expect("failed to wait on the C oracle");
    writer
        .join()
        .expect("oracle writer panicked")
        .expect("writing oracle input");
    assert!(
        output.status.success(),
        "C oracle failed: {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
    assert_eq!(
        lines.len(),
        inputs.len(),
        "C oracle returned {} lines for {} inputs",
        lines.len(),
        inputs.len()
    );
    lines
}

/// Run the Rust port over a single hex-encoded document and produce a line in
/// the same format as the C oracle: either `OK <hex...>` or `ERR ...`.
pub fn run_rust_hex(hex_input: &str) -> String {
    let input = unhex(hex_input);
    let mut parser = Parser::new(true, true);
    parser.register_variable("ABI", "unknown");
    match parser.parse(&input) {
        Ok(obj) => {
            let config = emit_config_bytes(&obj);
            let json = emit_json_bytes(&obj);
            let compact = emit_json_compact_bytes(&obj);
            let yaml = emit_yaml_bytes(&obj);
            let msgpack = emit_msgpack(&obj);
            format!(
                "OK {} {} {} {} {}",
                hex(&config),
                hex(&json),
                hex(&compact),
                hex(&yaml),
                hex(&msgpack)
            )
        }
        Err(err) => {
            let code = err.code.as_c();
            format!(
                "ERR {} {} {} {}",
                code,
                hex(err.message.as_bytes()),
                err.line,
                err.column
            )
        }
    }
}

/// Compare the Rust port against the C oracle for every input.
///
/// Error lines are compared in full: status, C error code, message text,
/// line, and column. Successful parses must match on every emitter output.
pub fn compare(inputs: &[String]) {
    let results = compare_all(inputs);
    let failures: Vec<_> = results.iter().filter(|r| !r.matched).collect();
    assert!(
        failures.is_empty(),
        "{}",
        failures
            .iter()
            .map(|r| format!("input={}\nC={}\nRust={}", r.input, r.expected, r.actual))
            .collect::<Vec<_>>()
            .join("\n---\n")
    );
}

/// Run every input through both oracles and report per-input results.
pub fn compare_all(inputs: &[String]) -> Vec<Comparison> {
    let expected = run_c_oracle(inputs);
    let mut out = Vec::with_capacity(inputs.len());
    for (input, expected) in inputs.iter().zip(expected) {
        let actual = run_rust_hex(input);
        let matched = oracle_lines_equal(&expected, &actual);
        out.push(Comparison {
            input: input.clone(),
            expected,
            actual,
            matched,
        });
    }
    out
}

/// Result of comparing one input between the C oracle and the Rust port.
pub struct Comparison {
    pub input: String,
    pub expected: String,
    pub actual: String,
    pub matched: bool,
}

/// Compare two oracle output lines structurally, including the entire error
/// line: code, message text, line, and column. No whitespace or field is
/// skipped.
pub fn oracle_lines_equal(expected: &str, actual: &str) -> bool {
    if expected != actual {
        return false;
    }
    let fields: Vec<&str> = expected.split(' ').collect();
    match fields.as_slice() {
        // OK <config> <json> <compact> <yaml> <msgpack>
        [status, ..] if *status == "OK" && fields.len() == 6 => true,
        // ERR <code> <hex-message> <line> <column>
        [status, ..] if *status == "ERR" && fields.len() == 5 => true,
        _ => false,
    }
}

/// Read a file's bytes as a hex string.
pub fn file_hex(path: &Path) -> String {
    let bytes = std::fs::read(path).expect("failed to read test file");
    hex(&bytes)
}

// ---------------------------------------------------------------------------
// Helpers added for the msgpack round-trip and performance tests. They do not
// alter the comparisons or assertions used by the basic differential suite.
// ---------------------------------------------------------------------------

/// Decode MessagePack with the port of C's parser. An error is rendered as
/// the oracle's full error line (`ERR <code> <hex message> <line> <column>`).
#[allow(dead_code)]
pub fn decode_msgpack(data: &[u8]) -> Result<libucl_rs::object::Object, String> {
    libucl_rs::msgpack::parse_msgpack(data).map_err(|err| {
        format!(
            "ERR {} {} {} {}",
            err.code.as_c(),
            hex(err.message.as_bytes()),
            err.line,
            err.column
        )
    })
}

/// Emit all five formats for an already parsed object, in oracle line format.
#[allow(dead_code)]
pub fn rust_ok_line(obj: &libucl_rs::object::Object) -> String {
    let config = emit_config_bytes(obj);
    let json = emit_json_bytes(obj);
    let compact = emit_json_compact_bytes(obj);
    let yaml = emit_yaml_bytes(obj);
    let msgpack = emit_msgpack(obj);
    format!(
        "OK {} {} {} {} {}",
        hex(&config),
        hex(&json),
        hex(&compact),
        hex(&yaml),
        hex(&msgpack)
    )
}

/// Run the oracle in MessagePack mode on a hex-encoded MessagePack input.
#[allow(dead_code)]
pub fn run_c_oracle_msgpack(hex_inputs: &[String]) -> Vec<String> {
    let lines: Vec<String> = hex_inputs
        .iter()
        .map(|input| format!("!mp {input}"))
        .collect();
    run_c_oracle(&lines)
}

/// Run the oracle's UCL -> MessagePack -> parse round trip on hex inputs.
#[allow(dead_code)]
pub fn run_c_oracle_roundtrip(hex_inputs: &[String]) -> Vec<String> {
    let lines: Vec<String> = hex_inputs
        .iter()
        .map(|input| format!("!rt {input}"))
        .collect();
    run_c_oracle(&lines)
}

/// Run the Rust port's UCL -> MessagePack -> parse round trip on a hex input.
/// Returns `Err` if either the UCL parse or the MessagePack decode fails.
#[allow(dead_code)]
pub fn run_rust_roundtrip_hex(hex_input: &str) -> Result<String, String> {
    let input = unhex(hex_input);
    let mut parser = Parser::new(true, true);
    parser.register_variable("ABI", "unknown");
    let obj = parser.parse(&input).map_err(|err| {
        format!(
            "ERR {} {} {} {}",
            err.code.as_c(),
            hex(err.message.as_bytes()),
            err.line,
            err.column
        )
    })?;
    let packed = emit_msgpack(&obj);
    let decoded = decode_msgpack(&packed)?;
    Ok(rust_ok_line(&decoded))
}

/// Run the Rust MessagePack parser and emit all formats for a hex input.
#[allow(dead_code)]
pub fn run_rust_msgpack_hex(hex_input: &str) -> Result<String, String> {
    let input = unhex(hex_input);
    let obj = decode_msgpack(&input)?;
    Ok(rust_ok_line(&obj))
}

/// Serialize a Rust `Object` in the exact canonical tree format used by the
/// C oracle's `print_tree`, including IEEE-754 float bits. Iterative so deep
/// trees never overflow the call stack.
#[allow(dead_code)]
pub fn rust_tree(root: &libucl_rs::object::Object) -> String {
    use libucl_rs::object::Object;
    enum Work<'a> {
        Node(&'a Object),
        Lit(&'static str),
        KeyPrefix(Vec<u8>, bool),
    }
    let mut out = String::new();
    let mut stack = vec![Work::Node(root)];
    while let Some(item) = stack.pop() {
        match item {
            Work::Lit(s) => out.push_str(s),
            Work::KeyPrefix(k, esc) => {
                out.push_str(&hex(&k));
                out.push(if esc { '!' } else { '=' });
            }
            Work::Node(obj) => match obj {
                Object::Null => out.push('N'),
                Object::Boolean(b) => out.push_str(if *b { "B1" } else { "B0" }),
                Object::Integer(i) => out.push_str(&format!("I{i}")),
                Object::Float(f) => out.push_str(&format!("F{:016x}", f.inner().to_bits())),
                Object::String(s) => {
                    out.push_str("S:");
                    out.push_str(&hex(s));
                }
                Object::SquotedString(s) => {
                    out.push_str("Q:");
                    out.push_str(&hex(s));
                }
                Object::MultilineString(s) => {
                    out.push_str("M:");
                    out.push_str(&hex(s));
                }
                Object::Binary(s) => {
                    out.push_str("Y:");
                    out.push_str(&hex(s));
                }
                Object::Array(items) => {
                    out.push('[');
                    stack.push(Work::Lit("]"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Work::Node(item));
                        if i > 0 {
                            stack.push(Work::Lit(","));
                        }
                    }
                }
                Object::Map(map) => {
                    let mut groups: Vec<Vec<(usize, &[u8], &Object)>> = Vec::new();
                    let mut index: std::collections::HashMap<Vec<u8>, usize> =
                        std::collections::HashMap::new();
                    let caseless = map.is_caseless();
                    for (i, (k, v)) in map.entries().iter().enumerate() {
                        let norm = if caseless {
                            k.to_ascii_lowercase()
                        } else {
                            k.clone()
                        };
                        match index.get(&norm) {
                            Some(&slot) => groups[slot].push((i, k.as_slice(), v)),
                            None => {
                                index.insert(norm, groups.len());
                                groups.push(vec![(i, k.as_slice(), v)]);
                            }
                        }
                    }
                    out.push('{');
                    stack.push(Work::Lit("}"));
                    for (gi, chain) in groups.into_iter().enumerate().rev() {
                        for (ei, (idx, k, v)) in chain.into_iter().enumerate().rev() {
                            stack.push(Work::Node(v));
                            stack.push(Work::KeyPrefix(k.to_vec(), map.key_escaped(idx)));
                            if ei > 0 {
                                stack.push(Work::Lit(";"));
                            }
                        }
                        if gi > 0 {
                            stack.push(Work::Lit(","));
                        }
                    }
                }
            },
        }
    }
    out
}

/// Format an `Object` plus tree and parser line/column as an oracle `!f`/`!mp2` line.
#[allow(dead_code)]
pub fn rust_ok_line_ex(obj: &libucl_rs::object::Object, line: u32, col: u32) -> String {
    format!("{} {} {line} {col}", rust_ok_line(obj), rust_tree(obj))
}

/// Format a `UclError` as an oracle `ERR` line.
#[allow(dead_code)]
pub fn rust_err_line(err: &libucl_rs::error::UclError) -> String {
    format!(
        "ERR {} {} {} {}",
        err.code.as_c(),
        hex(err.message.as_bytes()),
        err.line,
        err.column
    )
}

/// Encode variable registrations for the C oracle `!f` command.
#[allow(dead_code)]
pub fn format_vars_spec(vars: &[(&str, &str)]) -> String {
    if vars.is_empty() {
        return "-".to_string();
    }
    vars.iter()
        .map(|(k, v)| format!("{}={}", hex(k.as_bytes()), hex(v.as_bytes())))
        .collect::<Vec<_>>()
        .join(",")
}

/// Specification for a `!f` oracle query: `(disable_macro, lowercase_keys, vars, doc_hex)`.
#[allow(dead_code)]
pub type FlagSpec<'a> = (bool, bool, Vec<(&'a str, &'a str)>, String);

/// Run the C oracle with explicit flags and variables (`!f`).
#[allow(dead_code)]
pub fn run_c_oracle_flags(specs: &[FlagSpec<'_>]) -> Vec<String> {
    let lines: Vec<String> = specs
        .iter()
        .map(|(dm, lc, vars, doc_hex)| {
            format!(
                "!f {}{} {} {doc_hex}",
                u8::from(*dm),
                u8::from(*lc),
                format_vars_spec(vars)
            )
        })
        .collect();
    run_c_oracle(&lines)
}

/// Run the Rust parser with explicit flags and variables, returning the full
/// `!f` line format including canonical tree, line, and column.
#[allow(dead_code)]
pub fn run_rust_flags(
    disable_macro: bool,
    lowercase_keys: bool,
    vars: &[(&str, &str)],
    doc: &[u8],
) -> String {
    let mut parser = Parser::new(disable_macro, lowercase_keys);
    for (k, v) in vars {
        parser.register_variable(*k, *v);
    }
    match parser.parse(doc) {
        Ok(obj) => {
            assert!(!parser.has_error(), "has_error must be false on Ok");
            assert!(parser.error().is_none(), "error() must be None on Ok");
            rust_ok_line_ex(&obj, parser.line(), parser.column())
        }
        Err(err) => {
            assert!(parser.has_error(), "has_error must be true on Err");
            assert!(parser.error().is_some(), "error() must be Some on Err");
            rust_err_line(&err)
        }
    }
}

/// Run the C oracle in `!mp2` mode (includes canonical tree and line/col).
#[allow(dead_code)]
pub fn run_c_oracle_mp2(hex_inputs: &[String]) -> Vec<String> {
    let lines: Vec<String> = hex_inputs
        .iter()
        .map(|input| format!("!mp2 {input}"))
        .collect();
    run_c_oracle(&lines)
}

/// Run the Rust MessagePack parser in `!mp2` line format.
#[allow(dead_code)]
pub fn run_rust_mp2(data: &[u8]) -> String {
    match libucl_rs::msgpack::parse_msgpack(data) {
        Ok(obj) => rust_ok_line_ex(&obj, 1, 0),
        Err(err) => rust_err_line(&err),
    }
}

/// Fetch C's `ucl_chartable[256]`.
#[allow(dead_code)]
pub fn run_c_oracle_chartable() -> [u16; 256] {
    let lines = run_c_oracle(&["!chartable".to_string()]);
    let vals: Vec<u16> = lines[0]
        .split(' ')
        .map(|tok| u16::from_str_radix(tok, 16).expect("chartable hex"))
        .collect();
    assert_eq!(vals.len(), 256, "expected 256 chartable entries");
    vals.try_into().expect("256 entries")
}

/// Run the C oracle `!lookup` command.
#[allow(dead_code)]
pub fn run_c_oracle_lookup(queries: &[(bool, String, String)]) -> Vec<String> {
    let lines: Vec<String> = queries
        .iter()
        .map(|(lc, doc_hex, path_hex)| format!("!lookup {} {doc_hex} {path_hex}", u8::from(*lc)))
        .collect();
    run_c_oracle(&lines)
}

/// Run the C oracle `!fromstr` command.
#[allow(dead_code)]
pub fn run_c_oracle_fromstr(cases: &[(bool, bool, String)]) -> Vec<String> {
    let lines: Vec<String> = cases
        .iter()
        .map(|(trim, escape, data_hex)| {
            format!(
                "!fromstr {}{} {data_hex}",
                u8::from(*trim),
                u8::from(*escape)
            )
        })
        .collect();
    run_c_oracle(&lines)
}

/// Run the C oracle `!emit_float` command on IEEE-754 bit patterns.
#[allow(dead_code)]
pub fn run_c_oracle_emit_float(bits_list: &[u64]) -> Vec<String> {
    let lines: Vec<String> = bits_list
        .iter()
        .map(|bits| format!("!emit_float {bits:016x}"))
        .collect();
    run_c_oracle(&lines)
}

/// Locate the oracle binary for performance tests.
#[allow(dead_code)]
pub fn oracle_path() -> PathBuf {
    oracle_binary().clone()
}
