# Findings

Divergences between the Rust port and the C oracle built from the unmodified
upstream libucl sources. Each finding keeps its regression test; an open one
carries `#[ignore = "finding N"]` and fails under `--ignored`, a fixed one runs
in `cargo test` and must match C (meta checks skip the numbers in each test
file's `FIXED` list).

## Fixed

Commit: `75fe31b..87117c4` = the r2b bench commits in that range (not bisected per finding).

- **1** macro error message uses C diagnostic text. (`75fe31b..87117c4`)
- **2** leftover dot after a value is treated as a macro. (`75fe31b..87117c4`)
- **3** unquoted values containing spaces are split. (`75fe31b..87117c4`)
- **4** trailing backslash in a multi-word unquoted value. (`75fe31b..87117c4`)
- **5** named-key hierarchy is rejected (parser now ports C's state machine). (`d9c0062`)
- **6** invalid UTF-8 bytes are replaced lossily (keys and strings are bytes). (`d9c0062`)
- **7** unquoted `${...}` variable syntax is rejected. (`75fe31b..87117c4`)
- **8** heredoc terminator handling. (`75fe31b..87117c4`)
- **9** unit suffix result is emitted as float instead of integer. (`75fe31b..87117c4`)
- **10** numeric prefix with unknown suffix becomes an integer. (`75fe31b..87117c4`)
- **11** float formatting uses Rust display instead of C formatting. (`75fe31b..87117c4`)
- **12** CONFIG scalar array lacks trailing comma. (`75fe31b..87117c4`)
- **13** YAML array has an extra blank line before closing bracket. (`75fe31b..87117c4`)
- **14** YAML nested map entries lack separating commas. (`75fe31b..87117c4`)
- **15** consecutive repeated keys are not grouped as implicit arrays. (`75fe31b..87117c4`)
- **16** MessagePack string length encoding threshold differs. (`75fe31b..87117c4`)
- **17** single-quoted escape sequences are decoded. (`75fe31b..87117c4`)
- **18** CONFIG emitter loses single-quoted string spelling. (`75fe31b..87117c4`)
- **19** non-consecutive repeated keys are not grouped. (`75fe31b..87117c4`)
- **20** YAML flattens maps nested inside arrays. (`75fe31b..87117c4`)
- **21** CONFIG adds separator commas between array maps. (`75fe31b..87117c4`)
- **22** empty document emission. (`75fe31b..87117c4`)
- **23** empty collection emission. (`75fe31b..87117c4`)
- **24** unmatched container error code and message. (`75fe31b..87117c4`)
- **25** signed hexadecimal numbers are not parsed. (`75fe31b..87117c4`)
- **26** invalid hex token drops its alphabetic suffix. (`75fe31b..87117c4`)
- **27** unquoted value stops at brackets. (`75fe31b..87117c4`)
- **28** MessagePack emitter uses C's nonstandard negative fixint mapping. (`75fe31b..87117c4`)
- **29** MessagePack decoder uses C's nonstandard negative fixint mapping. (`75fe31b..87117c4`)
- **30** MessagePack empty string value rejected by C but accepted by Rust. (`cc1940d`)
- **31** MessagePack empty string key rejected by C but accepted by Rust. (`cc1940d`)
- **32** MessagePack top-level scalar rejected by C but accepted by Rust. (`cc1940d`)
- **33** MessagePack empty top-level container rejected by C but accepted by Rust. (`cc1940d`)
- **34** MessagePack empty input accepted by C but rejected by Rust. (`cc1940d`)
- **35** MessagePack fixstr lengths 16..31 are masked to 4 bits. (`75fe31b..87117c4`)
- **36** MessagePack trailing bytes rejected by C but ignored by Rust. (`cc1940d`)
- **37** MessagePack binary values lose their binary type on re-emission. (`da1943a`)
- **38** MessagePack decode errors lack C code, message, line and column. (`cc1940d`)
- **39** many-variables expansion is superlinear. (`d9c0062`)
- **40** generate key0 float formatting. (`75fe31b..87117c4`)
- **41** generate key4 array float. (`75fe31b..87117c4`)
- **42** generate key4 array float. (`75fe31b..87117c4`)
- **43** generate key9 float formatting. (`75fe31b..87117c4`)
- **44** generate key2 double escaping (test now builds the string like upstream, UCL_STRING_ESCAPE). (`765080b`)
- **45** generate key7 double escaping (same). (`765080b`)
- **52** streamline key2 double escaping (same). (`765080b`)
- **46** generate key14 array float. (`75fe31b..87117c4`)
- **47** generate key14 array float. (`75fe31b..87117c4`)
- **48** generate key17 array float. (`75fe31b..87117c4`)
- **49** generate key17 array float. (`75fe31b..87117c4`)
- **50** generate key14 trailing comma. (`75fe31b..87117c4`)
- **51** generate key17 trailing comma. (`75fe31b..87117c4`)
- **53** streamline key4 array float. (`75fe31b..87117c4`)
- **54** streamline key4 array float. (`75fe31b..87117c4`)

## Open

None.

## Known limits (not in any corpus)

- Nesting depth is capped at 1024 containers (`Nested` error); C has no cap. The
  Rust conversion, emitters and drop are recursive, so the cap prevents stack
  overflow. 2,000 nested `[` diverge from C.
  The MessagePack decoders apply the same cap (C's msgpack parser has none).
- A quoted key with an escaped uppercase letter (`"\u0041"=1; a=2`) is one
  implicit array in C (case-insensitive key match) and two keys in Rust.
- Macros: with `disable_macro=false` a known macro name is an error ("not
  supported by this port"); with macros disabled behaviour matches C.

## Finding details: MessagePack and bounded work (28-39)

## Finding 28: MessagePack emitter uses C's nonstandard negative fixint mapping

- Input hex: `613d2d31` (`a=-1`)
- C: `OK 61203d202d313b0a 7b0a202020202261223a202d310a7d 7b2261223a2d317d 613a202d31 81a161e1` (msgpack encodes `-1` as `0xe1`).
- Rust: `OK 61203d202d313b0a 7b0a202020202261223a202d310a7d 7b2261223a2d317d 613a202d31 81a161ff` (msgpack encodes `-1` as `0xff`).
- CONFIG/JSON/compact/YAML match; only the msgpack byte differs.
- Covers: msgpack direct `81a161d0e1`, `81a161d0e0`, `81a161d0ff`, `81a161d1ffff`, `81a161d2ffffffff`, `81a161d3ffffffffffffffff`; roundtrip `613d2d32`, `613d2d31`.
- Test: `finding_28_msgpack_negative_fixint_emit` (was `#[ignore = "finding 28"]` in `tests/msgpack_differential.rs`).

## Finding 29: MessagePack decoder uses C's nonstandard negative fixint mapping

- Input hex: `81a161e1` (map `a` → negative fixint `0xe1`)
- C: `OK 61203d202d313b0a 7b0a202020202261223a202d310a7d 7b2261223a2d317d 613a202d31 81a161e1` (decodes `0xe1` as `-1`).
- Rust: `OK 61203d202d33313b0a 7b0a202020202261223a202d33310a7d 7b2261223a2d33317d 613a202d3331 81a161e1` (decodes `0xe1` as `-31`).
- Covers: msgpack direct `81a161e1`, `81a161ff`, `81a161e0`; roundtrip `613d2d32`, `613d2d31`.
- Test: `finding_29_msgpack_negative_fixint_decode` (was `#[ignore = "finding 29"]` in `tests/msgpack_differential.rs`).

## Finding 30: MessagePack empty string value rejected by C but accepted by Rust

- Input hex: `81a161a0` (map `a` → empty fixstr)
- C: `ERR 0 63616e6e6f7420696e73657274206f626a6563742077697468206e6f206b6579 1 0` ("cannot insert object with no key").
- Rust: `OK 61203d2022223b0a 7b0a202020202261223a2022220a7d 7b2261223a22227d 613a202222 81a161a0` (`a = "";`).
- Covers: msgpack direct `81a161a0`; roundtrip `613d2222`.
- Test: `finding_30_msgpack_empty_string_value` (was `#[ignore = "finding 30"]` in `tests/msgpack_differential.rs`).

## Finding 31: MessagePack empty string key rejected by C but accepted by Rust

- Input hex: `81a0a161` (map empty fixstr key → `"a"`)
- C: `ERR 0 746f6f206c6f6e67206f7220656d707479206b6579 1 0` ("too long or empty key").
- Rust: `OK 203d202261223b0a 7b0a2020202022223a202261220a7d 7b22223a2261227d 3a20226122 81a0a161` (empty key with value `a`).
- Covers: msgpack direct `81a0a161`.
- Test: `finding_31_msgpack_empty_string_key` (was `#[ignore = "finding 31"]` in `tests/msgpack_differential.rs`).

## Finding 32: MessagePack top-level scalar rejected by C but accepted by Rust

- Input hex: `01` (a bare positive fixint `1`)
- C: `ERR 0 62616420746f70206c6576656c206f626a65637420666f72206d73677061636b 1 0` ("bad top level object for msgpack").
- Rust: `OK 31 31 31 31 01` (top-level integer `1`).
- Covers: msgpack direct `01`.
- Test: `finding_32_msgpack_top_level_scalar` (was `#[ignore = "finding 32"]` in `tests/msgpack_differential.rs`).

## Finding 33: MessagePack empty top-level container rejected by C but accepted by Rust

- Input hex: `80` (empty map)
- C: `ERR 0 72656164206173736f632076616c7565207768656e206e6f20636f6e7461696e657220726570726573656e746564 1 0` ("read assoc value when no container represented").
- Rust: `OK - 7b207d 7b7d 7b7d 80` (empty document).
- Covers: msgpack direct `80`, `90`; roundtrip `-`.
- Test: `finding_33_msgpack_empty_top_level_container` (was `#[ignore = "finding 33"]` in `tests/msgpack_differential.rs`).

## Finding 34: MessagePack empty input accepted by C but rejected by Rust

- Input hex: `-` (empty input)
- C: `OK - 7b0a0a7d 7b7d - 80` (empty document).
- Rust: `RUSTERR invalid MessagePack input`.
- Covers: msgpack direct `-`.
- Test: `finding_34_msgpack_empty_input` (was `#[ignore = "finding 34"]` in `tests/msgpack_differential.rs`).

## Finding 35: MessagePack fixstr lengths 16..31 are masked to 4 bits

- Input hex: `81a161b061616161616161616161616161616161` (map `a` → fixstr `0xb0` = length 16 followed by 16 `a` bytes)
- C: `OK 61203d202261616161616161616161616161616161223b0a 7b0a202020202261223a202261616161616161616161616161616161220a7d 7b2261223a2261616161616161616161616161616161227d 613a20226161616161616161616161616161616122 81a161b061616161616161616161616161616161` (value is 16 `a`s).
- Rust: `OK 61203d2022223b0a 7b0a202020202261223a2022220a7d 7b2261223a22227d 613a202222 81a161a0` (value is the empty string).
- Covers: msgpack direct `81a161b061616161616161616161616161616161`; roundtrip `613d223031323334353637383961626364656622`.
- Test: `finding_35_msgpack_fixstr_length_mask` (was `#[ignore = "finding 35"]` in `tests/msgpack_differential.rs`).

## Finding 36: MessagePack trailing bytes rejected by C but ignored by Rust

- Input hex: `81a1610100` (map `a` → `1` followed by a stray `00` byte)
- C: `ERR 0 656d70747920636f6e7461696e6572 1 0` ("empty container").
- Rust: `OK 61203d20313b0a 7b0a202020202261223a20310a7d 7b2261223a317d 613a2031 81a16101` (`a = 1;`).
- Covers: msgpack direct `81a1610100`, `81a16101ff`.
- Test: `finding_36_msgpack_trailing_bytes` (was `#[ignore = "finding 36"]` in `tests/msgpack_differential.rs`).

## Finding 37: MessagePack binary values lose their binary type on re-emission

- Input hex: `81a161c40178` (map `a` → bin8 of the single byte `x`)
- C: `OK 61203d202278223b0a 7b0a202020202261223a202278220a7d 7b2261223a2278227d 613a20227822 81a161c40178` (binary type preserved as `0xc4 0x01 0x78`).
- Rust: `OK 61203d202278223b0a 7b0a202020202261223a202278220a7d 7b2261223a2278227d 613a20227822 81a161a178` (re-emitted as fixstr `0xa1 0x78`).
- Covers: msgpack direct `81a161c40178`, `81a161c4020102`.
- Test: `finding_37_msgpack_binary_type` (was `#[ignore = "finding 37"]` in `tests/msgpack_differential.rs`).

## Finding 38: MessagePack decode errors lack C code, message, line and column

- Input hex: `c1` (never-used MessagePack marker)
- C: `ERR 0 756e6b6e6f776e206d73677061636b20666f726d61743a206331 1 0` ("unknown msgpack format: c1", code 0, line 1, column 0).
- Rust: `RUSTERR invalid MessagePack input` (no code, message, line or column).
- Covers: msgpack direct `c1`, `81a161c1`, `81a161`, `ca`.
- Test: `finding_38_msgpack_error_diagnostics` (was `#[ignore = "finding 38"]` in `tests/msgpack_differential.rs`).

## Finding 39: many-variables expansion is superlinear

- Input: `tests/performance.rs` `many_variables(n)` — `n` registered `$VXXXXXXXX` variables, each referenced once as `kX=$VXXXXXXXX;`.
- C: linear — the oracle runs with `UCL_PARSER_DISABLE_MACRO`, so variable expansion is skipped entirely.
- Rust: quadratic — expansion scans every registered variable for each `$` reference. At n=1500 (release) t(8n)/t(n)=86.06 > 32 (t_n=5.759 ms, t_8n=495.590 ms).
- Covers: the `many_variables` bounded-work shape only.
- Test: `finding_39_many_variables_superlinear` (was `#[ignore = "finding 39"]` in `tests/performance.rs`).

(Findings 28-39 are fixed; the C/Rust lines above are the pre-fix divergence.)
