//! Emitters: CONFIG, JSON, JSON_COMPACT, YAML and MessagePack.
//!
//! CONFIG, JSON, JSON_COMPACT and YAML mirror the structure of upstream
//! `ucl_emitter.c` (`ucl_emitter_common_elt` / `_start_object` /
//! `_end_object` / `_start_array` / `_end_array`), so separators, implicit
//! arrays, trailing commas and empty-container whitespace match C
//! byte-for-byte. MessagePack is delegated to `src/msgpack.rs`.
//!
//! The `*_bytes` functions return the exact bytes C emits (keys and strings
//! are copied raw, so invalid UTF-8 survives). The `String` variants are
//! lossy conveniences for valid UTF-8 objects.

use crate::chartable::{flag, test};
use crate::object::{Map, Object};

/// Emit an object in CONFIG (nginx-like) format.
pub fn emit_config(obj: &Object) -> String {
    lossy(emit_config_bytes(obj))
}

/// Emit an object in pretty JSON format.
pub fn emit_json(obj: &Object) -> String {
    lossy(emit_json_bytes(obj))
}

/// Emit an object in compact JSON format.
pub fn emit_json_compact(obj: &Object) -> String {
    lossy(emit_json_compact_bytes(obj))
}

/// Emit an object in YAML format.
pub fn emit_yaml(obj: &Object) -> String {
    lossy(emit_yaml_bytes(obj))
}

/// Emit the root object in CONFIG format (same as `emit_config`).
pub fn emit_config_root(obj: &Object) -> String {
    emit_config(obj)
}

/// CONFIG output as raw bytes.
pub fn emit_config_bytes(obj: &Object) -> Vec<u8> {
    emit_with_kind(obj, EmitterKind::Config)
}

/// Pretty JSON output as raw bytes.
pub fn emit_json_bytes(obj: &Object) -> Vec<u8> {
    emit_with_kind(obj, EmitterKind::Json)
}

/// Compact JSON output as raw bytes.
pub fn emit_json_compact_bytes(obj: &Object) -> Vec<u8> {
    emit_with_kind(obj, EmitterKind::JsonCompact)
}

/// YAML output as raw bytes.
pub fn emit_yaml_bytes(obj: &Object) -> Vec<u8> {
    emit_with_kind(obj, EmitterKind::Yaml)
}

/// Emit an object to MessagePack bytes.
pub fn emit_msgpack(obj: &Object) -> Vec<u8> {
    let mut out = Vec::new();
    crate::msgpack::encode_value(obj, &mut out);
    out
}

fn lossy(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EmitterKind {
    Config,
    Json,
    JsonCompact,
    Yaml,
}

struct Ctx {
    kind: EmitterKind,
    indent: usize,
}

impl Ctx {
    fn compact(&self) -> bool {
        self.kind == EmitterKind::JsonCompact
    }
}

/// A map key as C sees it: its bytes and `UCL_OBJECT_NEED_KEY_ESCAPE`.
#[derive(Clone, Copy)]
struct Key<'a> {
    bytes: &'a [u8],
    escape: bool,
}

type Out = Vec<u8>;

fn emit_with_kind(obj: &Object, kind: EmitterKind) -> Vec<u8> {
    let mut out = Vec::new();
    let mut ctx = Ctx { kind, indent: 0 };
    emit_elt(&mut out, &mut ctx, obj, true, None, true);
    out
}

fn write_indent(out: &mut Out, indent: usize) {
    out.resize(out.len() + indent * 4, b' ');
}

fn is_container(obj: &Object) -> bool {
    matches!(obj, Object::Map(_) | Object::Array(_))
}

/// C's `ucl_elt_string_write_json`.
fn write_json_string(out: &mut Out, s: &[u8]) {
    out.push(b'"');
    for &c in s {
        if test(
            c,
            flag::JSON_UNSAFE | flag::DENIED | flag::WHITESPACE_UNSAFE,
        ) {
            match c {
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                0x08 => out.extend_from_slice(b"\\b"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x0c => out.extend_from_slice(b"\\f"),
                0x0b => out.extend_from_slice(b"\\u000B"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b' ' => out.push(b' '),
                b'"' => out.extend_from_slice(b"\\\""),
                _ => out.extend_from_slice(b"\\uFFFD"),
            }
        } else {
            out.push(c);
        }
    }
    out.push(b'"');
}

/// C's `ucl_elt_string_write_squoted`.
fn write_squoted_string(out: &mut Out, s: &[u8]) {
    out.push(b'\'');
    for &c in s {
        if c == b'\'' {
            out.extend_from_slice(b"\\'");
        } else {
            out.push(c);
        }
    }
    out.push(b'\'');
}

/// Emit the key part of a map entry (C's `ucl_emitter_print_key`). `key ==
/// None` means the value is an array element or the root object.
fn write_key(out: &mut Out, ctx: &Ctx, key: Option<Key>, obj: &Object) {
    let Some(key) = key else { return };
    match ctx.kind {
        EmitterKind::Config => {
            if key.escape {
                write_json_string(out, key.bytes);
            } else {
                out.extend_from_slice(key.bytes);
            }
            if is_container(obj) {
                out.push(b' ');
            } else {
                out.extend_from_slice(b" = ");
            }
        }
        EmitterKind::Yaml => {
            if !key.bytes.is_empty() && key.escape {
                write_json_string(out, key.bytes);
            } else if !key.bytes.is_empty() {
                out.extend_from_slice(key.bytes);
            } else {
                out.extend_from_slice(b"null");
            }
            out.extend_from_slice(b": ");
        }
        EmitterKind::Json | EmitterKind::JsonCompact => {
            if key.bytes.is_empty() {
                out.extend_from_slice(b"null");
            } else {
                write_json_string(out, key.bytes);
            }
            if ctx.compact() {
                out.push(b':');
            } else {
                out.extend_from_slice(b": ");
            }
        }
    }
}

/// Emit the separator between two non-first elements (no indentation).
fn write_separator(out: &mut Out, ctx: &Ctx) {
    if ctx.compact() {
        out.push(b',');
    } else if ctx.kind == EmitterKind::Yaml && ctx.indent == 0 {
        out.push(b'\n');
    } else {
        out.extend_from_slice(b",\n");
    }
}

/// Separator used before an implicit array from a repeated key. Unlike
/// `write_separator`, C always uses a comma here (even for YAML at indent 0).
fn write_implicit_separator(out: &mut Out, ctx: &Ctx) {
    if ctx.compact() {
        out.push(b',');
    } else {
        out.extend_from_slice(b",\n");
    }
}

/// Mirror C's `ucl_emitter_finish_object`.
fn finish_object(out: &mut Out, ctx: &Ctx, obj: &Object, top: bool, is_array: bool) {
    if ctx.kind == EmitterKind::Config && !top {
        if is_container(obj) {
            out.push(b'\n');
        } else if is_array {
            out.extend_from_slice(b",\n");
        } else {
            out.extend_from_slice(b";\n");
        }
    }
}

/// Mirror C's `UCL_EMIT_IDENT_TOP_OBJ`.
fn is_ident_top(ctx: &Ctx, top: bool) -> bool {
    ctx.kind == EmitterKind::Json || ctx.kind == EmitterKind::JsonCompact || !top
}

/// Mirror C's `ucl_emitter_common_elt`.
fn emit_elt(out: &mut Out, ctx: &mut Ctx, obj: &Object, first: bool, key: Option<Key>, top: bool) {
    if ctx.kind != EmitterKind::Config && !first {
        write_separator(out, ctx);
    }
    if !ctx.compact() {
        write_indent(out, ctx.indent);
    }
    match obj {
        Object::Map(_) => {
            emit_start_object(out, ctx, obj, key, top);
            emit_end_object(out, ctx, obj, top);
        }
        Object::Array(_) => {
            emit_start_array(out, ctx, obj, key, None);
            emit_end_array(out, ctx, obj, top);
        }
        _ => {
            write_key(out, ctx, key, obj);
            emit_scalar(out, ctx, obj);
            finish_object(out, ctx, obj, top, key.is_none());
        }
    }
}

/// Mirror C's `ucl_emitter_common_start_object`.
fn emit_start_object(out: &mut Out, ctx: &mut Ctx, obj: &Object, key: Option<Key>, top: bool) {
    write_key(out, ctx, key, obj);
    if is_ident_top(ctx, top) {
        if ctx.compact() {
            out.push(b'{');
        } else {
            out.extend_from_slice(b"{\n");
        }
        ctx.indent += 1;
    }

    let Object::Map(m) = obj else { return };
    let mut first = true;
    if ctx.kind == EmitterKind::Config {
        // CONFIG keeps every value of a multi-value key on its own line, but
        // the key's values are grouped at the key's first occurrence.
        for values in grouped_entries(m) {
            for (k, v) in values {
                emit_elt(out, ctx, v, first, Some(k), false);
                first = false;
            }
        }
    } else {
        for values in grouped_entries(m) {
            if values.len() > 1 {
                // Implicit array from a repeated key.
                if !first {
                    write_implicit_separator(out, ctx);
                }
                if !ctx.compact() {
                    write_indent(out, ctx.indent);
                }
                let chain: Vec<&Object> = values.iter().map(|(_, v)| *v).collect();
                emit_start_array(out, ctx, values[0].1, Some(values[0].0), Some(&chain));
                emit_end_array(out, ctx, values[0].1, false);
            } else {
                emit_elt(out, ctx, values[0].1, first, Some(values[0].0), false);
            }
            first = false;
        }
    }
}

/// Mirror C's `ucl_emitter_common_end_object`.
fn emit_end_object(out: &mut Out, ctx: &mut Ctx, obj: &Object, top: bool) {
    if is_ident_top(ctx, top) {
        ctx.indent -= 1;
        if ctx.compact() {
            out.push(b'}');
        } else {
            if ctx.kind != EmitterKind::Config {
                out.push(b'\n');
            }
            write_indent(out, ctx.indent);
            out.push(b'}');
        }
    }
    finish_object(out, ctx, obj, top, false);
}

/// Mirror C's `ucl_emitter_common_start_array`. When `chain` is `Some`, the
/// array is the implicit multi-value key chain headed by `obj`; like C, a
/// chain whose head is an explicit array emits only that array's elements.
fn emit_start_array(
    out: &mut Out,
    ctx: &mut Ctx,
    obj: &Object,
    key: Option<Key>,
    chain: Option<&[&Object]>,
) {
    write_key(out, ctx, key, obj);
    if ctx.compact() {
        out.push(b'[');
    } else {
        out.extend_from_slice(b"[\n");
    }
    ctx.indent += 1;

    let mut first = true;
    match (obj, chain) {
        (Object::Array(arr), _) => {
            for v in arr {
                emit_elt(out, ctx, v, first, None, false);
                first = false;
            }
        }
        (_, Some(chain)) => {
            for v in chain {
                emit_elt(out, ctx, v, first, None, false);
                first = false;
            }
        }
        (_, None) => {}
    }
}

/// Mirror C's `ucl_emitter_common_end_array`.
fn emit_end_array(out: &mut Out, ctx: &mut Ctx, obj: &Object, top: bool) {
    ctx.indent -= 1;
    if ctx.compact() {
        out.push(b']');
    } else {
        if ctx.kind != EmitterKind::Config {
            out.push(b'\n');
        }
        write_indent(out, ctx.indent);
        out.push(b']');
    }
    finish_object(out, ctx, obj, top, true);
}

/// C's `ucl_maybe_long_string` (`LONG_STRING_LIMIT` 80).
fn is_long_string(s: &[u8], multiline: bool) -> bool {
    (s.len() > 80 || multiline) && s.contains(&b'\n')
}

fn emit_scalar(out: &mut Out, ctx: &Ctx, obj: &Object) {
    match obj {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Object::Float(fl) => out.extend_from_slice(fl.to_string().as_bytes()),
        Object::String(s)
        | Object::SquotedString(s)
        | Object::MultilineString(s)
        | Object::Binary(s) => {
            if ctx.kind != EmitterKind::Config {
                write_json_string(out, s);
            } else if is_long_string(s, matches!(obj, Object::MultilineString(_))) {
                out.extend_from_slice(b"<<EOD\n");
                out.extend_from_slice(s);
                out.extend_from_slice(b"\nEOD");
            } else if matches!(obj, Object::SquotedString(_)) {
                write_squoted_string(out, s);
            } else {
                write_json_string(out, s);
            }
        }
        Object::Array(_) | Object::Map(_) => {}
    }
}

/// Group a map's entries by key, in first-appearance order, collecting the
/// values of repeated keys into an implicit-array chain (mirroring C's hash
/// iteration with `next` chains). Each value keeps its own key flags.
fn grouped_entries(m: &Map) -> Vec<Vec<(Key<'_>, &Object)>> {
    let mut index: std::collections::HashMap<Vec<u8>, usize> = std::collections::HashMap::new();
    let mut out: Vec<Vec<(Key, &Object)>> = Vec::new();
    let caseless = m.is_caseless();
    for (i, (k, v)) in m.entries().iter().enumerate() {
        let key = Key {
            bytes: k,
            escape: m.key_escaped(i),
        };
        let lookup = if caseless {
            k.to_ascii_lowercase()
        } else {
            k.clone()
        };
        match index.get(&lookup) {
            Some(&slot) => out[slot].push((key, v)),
            None => {
                index.insert(lookup, out.len());
                out.push(vec![(key, v)]);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{Map, Object};

    #[test]
    fn config_emits_scalar() {
        let mut m = Map::new();
        m.insert("key", Object::Integer(7));
        let obj = Object::Map(m);
        let out = emit_config(&obj);
        assert_eq!(out, "key = 7;\n");
    }

    #[test]
    fn config_array_trailing_comma() {
        let obj = Object::Array(vec![Object::Integer(1)]);
        assert_eq!(emit_config(&obj), "[\n    1,\n]");
    }
}
