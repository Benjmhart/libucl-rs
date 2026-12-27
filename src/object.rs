//! The object model: `ucl_object_t` reimplemented as a safe Rust type.
//!
//! Objects preserve insertion order and allow duplicate keys (multi-value
//! keys), mirroring C's linked-list object representation. Duplicate keys are
//! materialised as arrays when emitted as JSON, matching upstream behaviour.
//!
//! Keys and strings are byte strings: like C, the parser keeps invalid UTF-8
//! (and NUL bytes produced by `\u0000`) exactly as they are.

use crate::chartable::{flag, test};
use crate::error::UclError;
use std::collections::HashSet;
use std::fmt;

/// A UCL object value, mirroring `ucl_type_t`.
#[derive(Clone, Debug, PartialEq)]
pub enum Object {
    /// Null value.
    Null,
    /// Boolean value.
    Boolean(bool),
    /// Integer number.
    Integer(i64),
    /// Floating point number.
    Float(Float),
    /// String value (raw bytes).
    String(Vec<u8>),
    /// String value that was single-quoted in the source; CONFIG re-emits it
    /// single-quoted and its backslashes are preserved (mirroring C's
    /// `UCL_OBJECT_SQUOTED` flag).
    SquotedString(Vec<u8>),
    /// String value read from a heredoc (`<<EOD`); CONFIG re-emits it as a
    /// heredoc when it contains a newline (C's `UCL_OBJECT_MULTILINE` flag).
    MultilineString(Vec<u8>),
    /// String decoded from MessagePack bin8/16/32 (C's `UCL_OBJECT_BINARY`):
    /// emitted as a string, but as bin again by the MessagePack emitter.
    Binary(Vec<u8>),
    /// Array of values.
    Array(Vec<Object>),
    /// Key/value object, preserving insertion order; duplicate keys allowed.
    Map(Map),
}

/// A floating point value that preserves the value as parsed so it can be
/// formatted the same way the C emitter does.
#[derive(Clone, Debug, PartialEq)]
pub struct Float(pub f64);

impl Float {
    pub fn new(value: f64) -> Self {
        Self(value)
    }
    pub fn inner(&self) -> f64 {
        self.0
    }
}

impl fmt::Display for Float {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Mirror C's `ucl_utstring_append_double`:
        //   if val == (int)val                     -> "%.1lf"
        //   else if fabs(val-(int)val) < 1e-7      -> "%.*lg" (DBL_DIG)
        //   else                                   -> "%lf"
        f.write_str(&format_double(self.0))
    }
}

/// Format a double exactly like C's `ucl_utstring_append_double`.
fn format_double(val: f64) -> String {
    const DELTA: f64 = 0.0000001;
    // C casts to `int` (32-bit). Rust's saturating `as i32` reproduces the
    // branch choice for every defined input; out-of-range values fall into the
    // `%lf` branch in both implementations.
    let int_part = (val as i32) as f64;
    if val.is_nan() {
        // glibc's `%lf` spelling.
        return if val.is_sign_negative() {
            "-nan"
        } else {
            "nan"
        }
        .to_string();
    }
    if val == int_part {
        format!("{:.1}", val)
    } else if (val - int_part).abs() < DELTA {
        format_general(val, 15)
    } else {
        format!("{:.6}", val)
    }
}

/// Reproduce C's `%.*lg` (general format with `precision` significant digits)
/// followed by trailing-zero stripping, as used for values very close to an
/// integer.
fn format_general(val: f64, precision: usize) -> String {
    let p = precision.max(1);
    if val == 0.0 {
        return "0".to_string();
    }
    // The exponent is chosen from the value rounded to `p` significant digits,
    // matching C's `%g` style selection.
    let sci = format!("{:.*e}", p - 1, val);
    let (mantissa, exp_str) = sci.split_once('e').expect("scientific form has e");
    let exp: i32 = exp_str.parse().expect("scientific exponent is a number");
    if exp < -4 || exp >= p as i32 {
        format!("{}e{:+03}", strip_zeros(mantissa), exp)
    } else {
        let frac = (p as i32 - 1 - exp).max(0) as usize;
        strip_zeros(&format!("{:.*}", frac, val))
    }
}

/// Strip trailing zeros after a decimal point, and the point itself if the
/// fractional part becomes empty, mirroring C's `%g`.
fn strip_zeros(text: &str) -> String {
    let mut out = text.to_string();
    if out.contains('.') {
        while out.ends_with('0') {
            out.pop();
        }
        if out.ends_with('.') {
            out.pop();
        }
    }
    out
}

/// An ordered map of key to value. Duplicate keys are stored as separate
/// entries so iteration order and multi-value keys survive exactly as parsed.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Map {
    /// Ordered list of (key, value) pairs; a key may appear more than once.
    entries: Vec<(Vec<u8>, Object)>,
    /// Per entry: C's `UCL_OBJECT_NEED_KEY_ESCAPE` flag (CONFIG and YAML
    /// print the key raw when it is unset).
    escape: Vec<bool>,
    /// Whether key matching and grouping are ASCII case-insensitive, mirroring
    /// C's `ucl_hash_t->caseless` (`UCL_PARSER_KEY_LOWERCASE`).
    caseless: bool,
}

/// C's `ucl_object_insert_key` rule: a key needs escaping when it contains a
/// `UCL_CHARACTER_UCL_UNSAFE` byte.
pub fn key_needs_escape(key: &[u8]) -> bool {
    key.iter().any(|&c| test(c, flag::UCL_UNSAFE))
}

impl Map {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            escape: Vec::with_capacity(cap),
            caseless: false,
        }
    }

    /// Set whether key lookup and grouping are ASCII case-insensitive.
    pub fn set_caseless(&mut self, caseless: bool) {
        self.caseless = caseless;
    }

    /// Whether key lookup and grouping are ASCII case-insensitive.
    pub fn is_caseless(&self) -> bool {
        self.caseless
    }

    fn key_matches(&self, a: &[u8], b: &[u8]) -> bool {
        if self.caseless {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert a (key, value) pair, preserving order. Duplicate keys are kept
    /// as separate entries (multi-value key).
    /// The key's escape flag follows C's `ucl_object_insert_key`.
    pub fn insert(&mut self, key: impl Into<Vec<u8>>, value: Object) {
        let key = key.into();
        let escape = key_needs_escape(&key);
        self.insert_flagged(key, value, escape);
    }

    /// Insert with an explicit `UCL_OBJECT_NEED_KEY_ESCAPE` flag (the parser
    /// sets it only for quoted keys holding escapes or unsafe bytes; C's
    /// MessagePack parser never sets it).
    pub fn insert_flagged(&mut self, key: impl Into<Vec<u8>>, value: Object, escape: bool) {
        self.entries.push((key.into(), value));
        self.escape.push(escape);
    }

    /// Whether entry `index` carries C's `UCL_OBJECT_NEED_KEY_ESCAPE` flag.
    pub fn key_escaped(&self, index: usize) -> bool {
        self.escape[index]
    }

    /// Look up the first value associated with `key`.
    pub fn get(&self, key: impl AsRef<[u8]>) -> Option<&Object> {
        let key = key.as_ref();
        self.entries
            .iter()
            .find(|(k, _)| self.key_matches(k.as_slice(), key))
            .map(|(_, v)| v)
    }

    /// Look up the first value associated with `key`, mutably.
    pub fn get_mut(&mut self, key: impl AsRef<[u8]>) -> Option<&mut Object> {
        let key = key.as_ref();
        let caseless = self.caseless;
        self.entries
            .iter_mut()
            .find(|(k, _)| {
                if caseless {
                    k.as_slice().eq_ignore_ascii_case(key)
                } else {
                    k.as_slice() == key
                }
            })
            .map(|(_, v)| v)
    }

    /// Iterate over (key, value) pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &Object)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }

    /// Return all values for `key` (for multi-value keys).
    pub fn get_all(&self, key: impl AsRef<[u8]>) -> Vec<&Object> {
        let key = key.as_ref();
        self.entries
            .iter()
            .filter(|(k, _)| self.key_matches(k.as_slice(), key))
            .map(|(_, v)| v)
            .collect()
    }

    /// Iterate over (key, value) entries in insertion order.
    pub fn entries(&self) -> &[(Vec<u8>, Object)] {
        &self.entries
    }

    /// Return the keys in order of first appearance (duplicates collapsed).
    pub fn keys_ordered(&self) -> Vec<Vec<u8>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (k, _) in &self.entries {
            let norm = if self.caseless {
                k.to_ascii_lowercase()
            } else {
                k.clone()
            };
            if seen.insert(norm) {
                out.push(k.clone());
            }
        }
        out
    }
}

/// Parse an unsigned base-10 array index matching C's `strtoul(part, &end, 10)`
/// as used in `ucl_object_lookup_path_char` (entire component must be consumed
/// and fit in `u32`).
fn parse_path_index(part: &str) -> Option<usize> {
    let s = part.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val: u64 = 0;
    for b in digits.bytes() {
        val = val.saturating_mul(10).saturating_add((b - b'0') as u64);
    }
    let ul = if neg { val.wrapping_neg() } else { val };
    Some((ul as u32) as usize)
}

/// Look up a value by a dot-separated path, mirroring
/// `ucl_object_lookup_path`.
pub fn lookup_path<'a>(root: &'a Object, path: &str) -> Option<&'a Object> {
    let mut cur = root;
    let mut found = None;
    for part in path.split('.') {
        if part.is_empty() {
            continue;
        }
        let next = match cur {
            Object::Array(arr) => {
                let idx = parse_path_index(part)?;
                arr.get(idx)?
            }
            Object::Map(m) => m.get(part)?,
            _ => return None,
        };
        cur = next;
        found = Some(next);
    }
    found
}

impl Object {
    /// `ucl_object_fromstring_common` with `UCL_STRING_TRIM` and/or
    /// `UCL_STRING_ESCAPE`: trim whitespace, then store the JSON-escaped text
    /// (the emitters escape it again, as in C).
    pub fn from_string_common(s: &[u8], trim: bool, escape: bool) -> Object {
        use crate::chartable::{TABLE, flag};
        let ws = |c: &u8| TABLE[*c as usize] & flag::WHITESPACE_UNSAFE != 0;
        let mut s = s;
        if trim {
            let start = s.iter().position(|c| !ws(c)).unwrap_or(s.len());
            s = &s[start..];
            let end = s.iter().rposition(|c| !ws(c)).map_or(0, |i| i + 1);
            s = &s[..end];
        }
        if !escape {
            return Object::String(s.to_vec());
        }
        let mut out = Vec::with_capacity(s.len());
        for &c in s {
            if TABLE[c as usize] & (flag::JSON_UNSAFE | flag::WHITESPACE_UNSAFE) == 0 {
                out.push(c);
                continue;
            }
            match c {
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                0x08 => out.extend_from_slice(b"\\b"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x0c => out.extend_from_slice(b"\\f"),
                0 => out.extend_from_slice(b"\\u0000"),
                0x0b => out.extend_from_slice(b"\\u000B"),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'"' => out.extend_from_slice(b"\\\""),
                // ' ' and any other flagged byte are kept as they are.
                _ => out.push(c),
            }
        }
        Object::String(out)
    }

    /// Return the type of this object as a string.
    pub fn type_name(&self) -> &'static str {
        match self {
            Object::Null => "null",
            Object::Boolean(_) => "boolean",
            Object::Integer(_) => "integer",
            Object::Float(_) => "float",
            Object::String(_)
            | Object::SquotedString(_)
            | Object::MultilineString(_)
            | Object::Binary(_) => "string",
            Object::Array(_) => "array",
            Object::Map(_) => "object",
        }
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Object::Map(_))
    }
    pub fn is_array(&self) -> bool {
        matches!(self, Object::Array(_))
    }
    pub fn is_string(&self) -> bool {
        matches!(
            self,
            Object::String(_)
                | Object::SquotedString(_)
                | Object::MultilineString(_)
                | Object::Binary(_)
        )
    }
    pub fn is_integer(&self) -> bool {
        matches!(self, Object::Integer(_))
    }
    pub fn is_float(&self) -> bool {
        matches!(self, Object::Float(_))
    }
    pub fn is_boolean(&self) -> bool {
        matches!(self, Object::Boolean(_))
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Object::Null)
    }

    /// The string's bytes, if this is a string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Object::String(s)
            | Object::SquotedString(s)
            | Object::MultilineString(s)
            | Object::Binary(s) => Some(s),
            _ => None,
        }
    }

    /// The string as UTF-8, if this is a string holding valid UTF-8.
    pub fn as_string(&self) -> Option<&str> {
        self.as_bytes().and_then(|b| std::str::from_utf8(b).ok())
    }
    pub fn as_integer(&self) -> Option<i64> {
        match self {
            Object::Integer(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_float(&self) -> Option<f64> {
        match self {
            Object::Float(f) => Some(f.0),
            _ => None,
        }
    }
    /// Convert an `Object` into a `UclError` when a value has the wrong type.
    pub fn as_boolean(&self) -> Option<bool> {
        match self {
            Object::Boolean(b) => Some(*b),
            _ => None,
        }
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // Drop nested containers iteratively so deep trees never overflow
        // the call stack, even in unoptimized debug builds.
        let mut stack = Vec::new();
        match self {
            Object::Array(items) => stack.append(items),
            Object::Map(map) => {
                for (_, val) in map.entries.drain(..) {
                    stack.push(val);
                }
            }
            _ => return,
        }
        while let Some(mut node) = stack.pop() {
            match &mut node {
                Object::Array(items) => stack.append(items),
                Object::Map(map) => {
                    for (_, val) in map.entries.drain(..) {
                        stack.push(val);
                    }
                }
                _ => {}
            }
        }
    }
}

impl fmt::Display for Object {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Object::Null => write!(f, "null"),
            Object::Boolean(b) => write!(f, "{}", b),
            Object::Integer(i) => write!(f, "{}", i),
            Object::Float(fl) => write!(f, "{}", fl),
            Object::String(s)
            | Object::SquotedString(s)
            | Object::MultilineString(s)
            | Object::Binary(s) => {
                write!(f, "{}", String::from_utf8_lossy(s))
            }
            Object::Array(_) => write!(f, "[array]"),
            Object::Map(_) => write!(f, "[object]"),
        }
    }
}

/// Convert an `Object` into a `UclError` when a value has the wrong type.
pub fn wrong_type(obj: &Object, expected: &str) -> UclError {
    UclError::syntax(
        format!("expected {expected}, got {}", obj.type_name()),
        0,
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_insert_and_get() {
        let mut m = Map::new();
        m.insert("a", Object::Integer(1));
        m.insert("b", Object::Integer(2));
        assert_eq!(m.len(), 2);
        assert_eq!(m.get("a"), Some(&Object::Integer(1)));
    }

    #[test]
    fn duplicate_keys_are_multi_value() {
        let mut m = Map::new();
        m.insert("key", Object::Integer(1));
        m.insert("key", Object::Integer(2));
        assert_eq!(m.get("key"), Some(&Object::Integer(1)));
        assert_eq!(m.get_all("key").len(), 2);
        assert_eq!(m.keys_ordered(), vec![b"key".to_vec()]);
    }

    #[test]
    fn lookup_path_nested() {
        let mut inner = Map::new();
        inner.insert("x", Object::Integer(7));
        let mut outer = Map::new();
        outer.insert("sec", Object::Map(inner));
        let root = Object::Map(outer);
        assert_eq!(lookup_path(&root, "sec.x"), Some(&Object::Integer(7)));
        assert_eq!(lookup_path(&root, "sec.missing"), None);
    }
}
