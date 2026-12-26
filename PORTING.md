# Porting libucl to safe Rust

## Why this port

libucl parses configuration files (Universal Configuration Language, a superset
of JSON) in C. It is used by FreeBSD `pkg` and `rspamd`, contexts in which the
configuration input is frequently attacker-influenced. A memory-safety bug in
the C parser can therefore be a security issue.

## CVE history

CVE history is **not verified here (no network in the bench)**. Earlier
identifiers and descriptions were unverified and have been removed; the
reviewer should fill this section in from an authoritative source.

## Existing Rust crates

The following Rust crates were surveyed before this port was undertaken:

- **libucl / ucl / uclicious**: bindings to the C libucl library. Not a safe
  standalone implementation; they require the C library and a toolchain at
  build time.
- **serde_ucl**: a serde-based UCL parser. Not C-compatible and not a drop-in
  replacement for the C object model and emitters.
- **ucl-parser**: a Rust UCL parser. Not C-compatible and does not implement
  the full set of upstream emitters.

None of these provide a safe, dependency-free, standalone reimplementation of
the upstream C object model, emitters, and MessagePack parser with byte-level
differential compatibility against the C oracle.

## C-to-Rust mapping

| C mechanism | Safe Rust representation |
| --- | --- |
| `ucl_object_t` with tagged union and `next` pointer for multi-value keys | `Object` enum with `Vec<Object>` for arrays and `Vec<(Vec<u8>, Object)>` for maps (insertion order preserved, duplicate keys retained); keys and strings are raw bytes; `SQUOTED`/`MULTILINE` flags become `SquotedString`/`MultilineString`, `NEED_KEY_ESCAPE` a per-entry flag |
| `ucl_parser` state machine with chunked input and state stack | `Parser`: a port of `ucl_state_machine` and its helpers over one chunk, building objects in an arena; `ucl_chunk_skipc` line/column tracking and `ucl_set_err` messages |
| `ucl_error_t` codes + `ucl_parser_get_error` / `get_linenum` / `get_column` | `UclError` carrying `UclErrorCode`, message text, line, and column |
| `ucl_object_emit` (JSON, JSON_COMPACT, CONFIG, YAML, MSGPACK) | `emit_json`, `emit_json_compact`, `emit_config`, `emit_yaml`, `emit_msgpack` functions |
| `ucl_msgpack.c` encode/decode | `msgpack::encode_value` / `msgpack::decode_value` |
| Variable expansion (`$VAR`/`${VAR}`, `$$` escaping) | port of `ucl_check_variable` / `ucl_expand_variable` / `ucl_expand_single_variable` (off with macros disabled, as in C) |
| Container nesting (C: 65535 named-key levels, value containers unbounded) | same 65535 check, plus a 1024-container stack cap (`UclErrorCode::Nested`) because conversion and emitters recurse |
| C pointer arithmetic and manual memory management | Safe owned `Vec<u8>`, `String`, and `Box`-free data structures |

## Test coverage

Run everything with `cargo test -j 2` or `make test`. The test suite covers:

- Unit tests for the character table, object model, parser, emitters, and MessagePack.
- Differential tests against every upstream `tests/basic` case, comparing the Rust
  port byte-for-byte against the C oracle built from the unmodified upstream sources.
- The C oracle is built by `build.rs` into `OUT_DIR` when the default `c-oracle`
  feature is enabled; differential tests are gated on that feature, so building
  without gcc requires `--no-default-features`.
- Documented divergences (findings 1–27) are pinned as ignored regression tests
  carrying their finding markers that fail under `--ignored`, and are described
  in `FINDINGS.md`.

## Unsafe-free proof

The library and every Rust test target contain `#![forbid(unsafe_code)]`. There are
no normal or development dependencies. `build.rs` compiles only the test-only C
oracle from the unmodified upstream sources when the default `c-oracle` feature
is enabled; the oracle is never linked into the Rust library:

```sh
grep -RIn --include='*.rs' -E '\bunsafe[[:space:]]*\{' src tests
cargo tree --edges normal      # only libucl-rs itself
cargo clippy --all-targets -- -D warnings
```

The C oracle and Makefile are test-only reference programs and are not linked
into the Rust library.

## Speed table

Release build, best of 5 iterations, nanoseconds, measured by `tests/speed.rs`
(`cargo test --release --test speed -- --nocapture`) against the C oracle built
from the unmodified upstream sources (`tests/c_oracle.c --bench`). Rust is the
safe port; C is the oracle binary. Inputs are deterministic UCL documents of
increasing size (tiny: 20 flat keys, medium: 500 nested hosts, large: 100k
integers).

| input  | bytes | Rust parse ns | C parse ns | Rust config ns | C config ns | Rust json ns | C json ns |
| ------ | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| tiny   | 360 | 3268 | 7516 | 896 | 1079 | 1590 | 1282 |
| medium | 44645 | 576605 | 681789 | 85811 | 215954 | 188051 | 225526 |
| large  | 588900 | 6531399 | 12258339 | 2033301 | 13750957 | 2289204 | 10948039 |

