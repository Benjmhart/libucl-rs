# libucl-rs

A safe, dependency-free Rust port of the in-scope parts of
[vstakhov/libucl](https://github.com/vstakhov/libucl) **0.9.4**
(`058286f4f85e2a66130e8bdaddf402d9c78d259c`). The BSD-2-Clause licence is
retained at crate-root `LICENSE` and `upstream/COPYING`. Vsevolod Stakhov and
contributors are credited upstream.

The port matches libucl 0.9.4 (`058286f`). libucl 0.10.0 (2026-10-31) is out
with later parser fixes, so behaviour can differ from current libucl.

## Why this port

libucl parses configuration files (Universal Configuration Language, a superset
of JSON) in C. It is used by FreeBSD `pkg` and `rspamd`, contexts in which the
configuration input is frequently attacker-influenced. A memory-safety bug in
the C parser can therefore be a security issue.

Reported CVE history for libucl (not re-verified for this port; confirm at NVD):

- **CVE-2026-0708**: listed for `ucl_object_emit` (denial of service); id and
  affected versions not confirmed here.
- **CVE-2025-6499**: heap-based buffer overflow in `ucl_parse_multiline_string`.
  Affects libucl up to 0.9.2.
- **CVE-2025-11010**: heap-based buffer overflow in `ucl_include_common`.
  Affects libucl up to 0.9.2.

A safe Rust port removes the memory-unsafe surface of the C parser while
preserving byte-for-byte emitter compatibility with the upstream C oracle.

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

## Scope

In scope: the UCL and JSON parser (comments, multiline/heredoc strings,
single/double-quoted strings with escapes, numbers with suffixes
`k`/`kb`/`min`/`ms`/…, booleans, null, implicit arrays from repeated keys,
variables registered through the API and `$VAR`/`${VAR}` expansion), the object
model (types, lookup by key and path, iteration order), and the emitters
(`UCL_EMIT_JSON`, `JSON_COMPACT`, `CONFIG`, `YAML`, `MSGPACK`) plus the
MessagePack parser.

Out of scope: macros (`.include`/`.priority`/`.load`/`.inherit` — both the
oracle and the port run with `UCL_PARSER_DISABLE_MACRO` and must give the same
error), schema validation, S-expressions, Lua/Python bindings.

## How this port was made

AI coding agents wrote this port: a hosted model (DeepSeek) did the first port and most C-parity fixes, and Claude
finished the remaining fixes. Separate AI reviews checked it over several rounds: no `unsafe`, parse and emit output
compared against the unmodified C original 0.9.4 (vendored in `upstream/`) on the upstream test corpus, 54 documented
differential findings fixed, 0 divergences on 150,000 fixed-seed generated, truncated and bit-flipped inputs, bounded
work and nesting depth, clippy clean. Issues and corrections are welcome.

## Build and test

```sh
cargo test -j 2              # includes differential tests against the C oracle
cargo clippy --all-targets -- -D warnings
cargo fmt --check
make test                    # builds the C oracle, then runs cargo test
```

The crate has no dependencies. `crates.io` may be unreachable; no network
access is required at build or test time.

The `c-oracle` feature is enabled by default. It compiles the unmodified
upstream C sources (via `gcc`) to build a test oracle used by the differential
tests. Users who do not want `gcc` at build time can disable it:

```sh
cargo test --no-default-features -j 2
```

The library itself contains no `unsafe` code (`#![forbid(unsafe_code)]`) and is
not linked to the C sources.
