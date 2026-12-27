//! Minimised regression tests for differential audit findings.

#![cfg(feature = "c-oracle")]
#![forbid(unsafe_code)]

mod common;

use common::{
    hex, run_c_oracle_chartable, run_c_oracle_flags, run_c_oracle_lookup, run_rust_flags, rust_tree,
};
use libucl_rs::chartable;
use libucl_rs::object::lookup_path;
use libucl_rs::parser::Parser;

#[test]
fn chartable_matches_c_for_all_bytes() {
    let c_table = run_c_oracle_chartable();
    assert_eq!(chartable::TABLE, c_table, "chartable::TABLE differs from C");

    for b in 0u8..=255 {
        let cf = c_table[b as usize];
        let has = |f: u16| (cf & f) != 0;
        assert_eq!(
            chartable::is_denied(b),
            has(chartable::flag::DENIED),
            "is_denied({b:#04x})"
        );
        assert_eq!(
            chartable::is_key_char(b),
            has(chartable::flag::KEY),
            "is_key_char({b:#04x})"
        );
        assert_eq!(
            chartable::is_key_start(b),
            has(chartable::flag::KEY_START),
            "is_key_start({b:#04x})"
        );
        assert_eq!(
            chartable::is_whitespace(b),
            has(chartable::flag::WHITESPACE),
            "is_whitespace({b:#04x})"
        );
        assert_eq!(
            chartable::is_whitespace_unsafe(b),
            has(chartable::flag::WHITESPACE_UNSAFE),
            "is_whitespace_unsafe({b:#04x})"
        );
        assert_eq!(
            chartable::is_value_end(b),
            has(chartable::flag::VALUE_END),
            "is_value_end({b:#04x})"
        );
        assert_eq!(
            chartable::is_value_str(b),
            has(chartable::flag::VALUE_STR),
            "is_value_str({b:#04x})"
        );
        assert_eq!(
            chartable::is_value_digit_start(b),
            has(chartable::flag::VALUE_DIGIT_START),
            "is_value_digit_start({b:#04x})"
        );
        assert_eq!(
            chartable::is_key_sep(b),
            has(chartable::flag::KEY_SEP),
            "is_key_sep({b:#04x})"
        );
        assert_eq!(
            chartable::is_json_unsafe(b),
            has(chartable::flag::JSON_UNSAFE),
            "is_json_unsafe({b:#04x})"
        );
        assert_eq!(
            chartable::is_ucl_unsafe(b),
            has(chartable::flag::UCL_UNSAFE),
            "is_ucl_unsafe({b:#04x})"
        );
    }
}

#[test]
fn lookup_path_matches_c() {
    let doc = b"sec { x = 7; arr = [10, 20, { y = 30; }]; } a = 1;".as_slice();
    let cases: &[(&str, bool)] = &[
        ("sec.x", true),
        (".sec.x", true),
        (".sec........x...", true),
        ("sec.arr.1", true),
        ("sec.arr.2.y", true),
        ("sec.arr.3", true),
        ("sec.arr.foo", true),
        ("sec.missing", true),
        ("a..sec", true),
        ("", true),
        ("...", true),
        ("SEC.X", true),
        ("SEC.X", false),
    ];
    let queries: Vec<(bool, String, String)> = cases
        .iter()
        .map(|(path, lc)| (*lc, hex(doc), hex(path.as_bytes())))
        .collect();
    let expected = run_c_oracle_lookup(&queries);
    for ((path, lc), c_line) in cases.iter().zip(&expected) {
        let mut parser = Parser::new(true, *lc);
        let obj = parser.parse(doc).expect("doc parses");
        let r_line = match lookup_path(&obj, path) {
            Some(found) => format!("FOUND {}", rust_tree(found)),
            None => "NONE".to_string(),
        };
        assert_eq!(
            &r_line, c_line,
            "lookup_path({path:?}, lc={lc}): C={c_line} Rust={r_line}"
        );
    }
}

#[test]
fn caseless_escaped_uppercase_key_merges_with_lowercase() {
    let cases: &[&[u8]] = &[br#""\u0041"=1;a=2"#, br#"a=1;"\u0041"=2"#];
    let specs: Vec<common::FlagSpec<'_>> = cases
        .iter()
        .map(|doc| (true, true, vec![], hex(doc)))
        .collect();
    let expected = run_c_oracle_flags(&specs);
    for (doc, c_line) in cases.iter().zip(&expected) {
        let r_line = run_rust_flags(true, true, &[], doc);
        assert_eq!(
            &r_line,
            c_line,
            "caseless key input={}: C={c_line} Rust={r_line}",
            hex(doc)
        );
    }
}

#[test]
fn deep_nesting_1000_ucl_and_msgpack_matches_c_without_stack_overflow() {
    // Depth near MAX_DEPTH needs more than the 2 MiB test-thread stack in debug builds.
    std::thread::Builder::new()
        .name("deep_nesting_1000".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let depth = 1000usize;
            let mut ucl = vec![b'['; depth];
            ucl.push(b'1');
            ucl.extend(std::iter::repeat_n(b']', depth));
            let c_ucl = run_c_oracle_flags(&[(true, true, vec![], hex(&ucl))])
                .pop()
                .expect("oracle !f line");
            let r_ucl = run_rust_flags(true, true, &[], &ucl);
            assert_eq!(r_ucl, c_ucl, "depth-1000 UCL differs from C");

            let mut mp = vec![0x91u8; depth];
            mp.push(0xc0);
            let c_mp = common::run_c_oracle_mp2(&[hex(&mp)])
                .pop()
                .expect("oracle !mp2 line");
            let r_mp = common::run_rust_mp2(&mp);
            assert_eq!(r_mp, c_mp, "depth-1000 msgpack differs from C");
        })
        .expect("spawn 8 MiB thread")
        .join()
        .expect("depth-1000 nesting thread panicked");
}
