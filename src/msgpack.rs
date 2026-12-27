//! MessagePack encode/decode, mirroring upstream `ucl_msgpack.c`.
//!
//! Used for the `UCL_EMIT_MSGPACK` emitter and the MessagePack parser.

use crate::error::{UclError, UclErrorCode};
use crate::object::{Float, Object};
use crate::parser::MAX_DEPTH;

const TOO_DEEP: &str = "objects are nesting too deep (over 1024 levels, a limit of this port)";
use std::collections::HashSet;

const MP_NIL: u8 = 0xc0;
const MP_FALSE: u8 = 0xc2;
const MP_TRUE: u8 = 0xc3;
const MP_UINT8: u8 = 0xcc;
const MP_UINT16: u8 = 0xcd;
const MP_UINT32: u8 = 0xce;
const MP_UINT64: u8 = 0xcf;
const MP_INT8: u8 = 0xd0;
const MP_INT16: u8 = 0xd1;
const MP_INT32: u8 = 0xd2;
const MP_INT64: u8 = 0xd3;
const MP_FLOAT32: u8 = 0xca;
const MP_FLOAT64: u8 = 0xcb;
const MP_STR8: u8 = 0xd9;
const MP_STR16: u8 = 0xda;
const MP_STR32: u8 = 0xdb;
const MP_BIN8: u8 = 0xc4;
const MP_BIN16: u8 = 0xc5;
const MP_BIN32: u8 = 0xc6;
const MP_ARRAY16: u8 = 0xdc;
const MP_ARRAY32: u8 = 0xdd;
const MP_MAP16: u8 = 0xde;
const MP_MAP32: u8 = 0xdf;

/// Encode an object into MessagePack bytes iteratively so deeply nested trees
/// never overflow the call stack.
pub fn encode_value(root: &Object, out: &mut Vec<u8>) {
    enum Item<'a> {
        Key(&'a [u8]),
        Val(&'a Object),
    }
    let mut stack: Vec<Item<'_>> = vec![Item::Val(root)];
    while let Some(item) = stack.pop() {
        match item {
            Item::Key(k) => encode_str(k, out),
            Item::Val(obj) => match obj {
                Object::Null => out.push(MP_NIL),
                Object::Boolean(b) => out.push(if *b { MP_TRUE } else { MP_FALSE }),
                Object::Integer(i) => encode_int(*i, out),
                Object::Float(fl) => {
                    out.push(MP_FLOAT64);
                    out.extend_from_slice(&fl.inner().to_be_bytes());
                }
                Object::String(s) | Object::SquotedString(s) | Object::MultilineString(s) => {
                    encode_str(s, out)
                }
                Object::Binary(b) => {
                    // ucl_emitter_print_binary_string_msgpack
                    if b.len() <= 0xff {
                        out.extend_from_slice(&[MP_BIN8, b.len() as u8]);
                    } else if b.len() <= 0xffff {
                        out.push(MP_BIN16);
                        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
                    } else {
                        out.push(MP_BIN32);
                        out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                    }
                    out.extend_from_slice(b);
                }
                Object::Array(arr) => {
                    if arr.len() < 16 {
                        out.push(0x90 | arr.len() as u8);
                    } else if arr.len() < 65536 {
                        out.push(MP_ARRAY16);
                        out.extend_from_slice(&(arr.len() as u16).to_be_bytes());
                    } else {
                        out.push(MP_ARRAY32);
                        out.extend_from_slice(&(arr.len() as u32).to_be_bytes());
                    }
                    for v in arr.iter().rev() {
                        stack.push(Item::Val(v));
                    }
                }
                Object::Map(m) => {
                    // C's msgpack emitter encodes the map header using the total
                    // number of stored values (including duplicate keys) but then
                    // writes only the first value for each key.
                    let mut seen = HashSet::new();
                    let mut kv: Vec<(&Vec<u8>, &Object)> = Vec::new();
                    let caseless = m.is_caseless();
                    for (k, v) in m.entries() {
                        let norm = if caseless {
                            k.to_ascii_lowercase()
                        } else {
                            k.clone()
                        };
                        if seen.insert(norm) {
                            kv.push((k, v));
                        }
                    }
                    let n = m.len();
                    if n < 16 {
                        out.push(0x80 | n as u8);
                    } else if n < 65536 {
                        out.push(MP_MAP16);
                        out.extend_from_slice(&(n as u16).to_be_bytes());
                    } else {
                        out.push(MP_MAP32);
                        out.extend_from_slice(&(n as u32).to_be_bytes());
                    }
                    for (k, v) in kv.into_iter().rev() {
                        stack.push(Item::Val(v));
                        stack.push(Item::Key(k.as_slice()));
                    }
                }
            },
        }
    }
}

fn encode_int(i: i64, out: &mut Vec<u8>) {
    if i >= 0 {
        let u = i as u64;
        if u <= 0x7f {
            out.push(u as u8);
        } else if u <= 0xff {
            out.push(MP_UINT8);
            out.push(u as u8);
        } else if u <= 0xffff {
            out.push(MP_UINT16);
            out.extend_from_slice(&(u as u16).to_be_bytes());
        } else if u <= 0xffff_ffff {
            out.push(MP_UINT32);
            out.extend_from_slice(&(u as u32).to_be_bytes());
        } else {
            out.push(MP_UINT64);
            out.extend_from_slice(&u.to_be_bytes());
        }
    } else {
        // Mirror C's `ucl_emitter_print_int_msgpack`: uses `uval = abs(val)`
        // compared against signed `INT*_MAX` bounds.
        let uval = i.unsigned_abs();
        if i > -(1 << 5) {
            // C's nonstandard negative fixint range: `0xe0 | abs(i)`.
            out.push(0xe0u8 | (uval as u8));
        } else if uval <= i8::MAX as u64 {
            out.push(MP_INT8);
            out.push(i as i8 as u8);
        } else if uval <= i16::MAX as u64 {
            out.push(MP_INT16);
            out.extend_from_slice(&(i as i16).to_be_bytes());
        } else if uval <= i32::MAX as u64 {
            out.push(MP_INT32);
            out.extend_from_slice(&(i as i32).to_be_bytes());
        } else {
            out.push(MP_INT64);
            out.extend_from_slice(&i.to_be_bytes());
        }
    }
}

fn encode_str(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.len() <= 0x1f {
        out.push(0xa0 | bytes.len() as u8);
    } else if bytes.len() < 256 {
        out.push(MP_STR8);
        out.push(bytes.len() as u8);
    } else if bytes.len() < 65536 {
        out.push(MP_STR16);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        out.push(MP_STR32);
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

// ----- decoder: a port of `ucl_msgpack_consume` (ucl_msgpack.c) -----

/// `enum ucl_msgpack_format`, in C's order (its values appear in C's error
/// messages).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fmt {
    PositiveFixint = 0,
    Fixmap,
    Fixarray,
    Fixstr,
    Nil,
    False,
    True,
    Bin8,
    Bin16,
    Bin32,
    Ext8,
    Ext16,
    Ext32,
    Float32,
    Float64,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Int8,
    Int16,
    Int32,
    Int64,
    Fixext1,
    Fixext2,
    Fixext4,
    Fixext8,
    Fixext16,
    Str8,
    Str16,
    Str32,
    Array16,
    Array32,
    Map16,
    Map32,
    NegativeFixint,
}

const FIXED: u8 = 1;
const CONTAINER: u8 = 2;
const TYPEVALUE: u8 = 4;
const EXT: u8 = 8;
const ASSOC: u8 = 16;
const KEY: u8 = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Func {
    Map,
    Array,
    Str,
    Int,
    Float,
    Bool,
    Null,
    Ignore,
}

/// One row of C's `parsers[]` table: prefix, prefix bits, format, length,
/// flags, parse function. Searched in this order, like C.
struct TypeParser {
    prefix: u8,
    prefixlen: u8,
    fmt: Fmt,
    len: u8,
    flags: u8,
    func: Func,
}

macro_rules! tp {
    ($p:expr, $pl:expr, $f:ident, $l:expr, $fl:expr, $fn:ident) => {
        TypeParser {
            prefix: $p,
            prefixlen: $pl,
            fmt: Fmt::$f,
            len: $l,
            flags: $fl,
            func: Func::$fn,
        }
    };
}

const PARSERS: &[TypeParser] = &[
    tp!(0xa0, 3, Fixstr, 0, FIXED | KEY, Str),
    tp!(0x00, 1, PositiveFixint, 0, FIXED | TYPEVALUE, Int),
    tp!(0xe0, 3, NegativeFixint, 0, FIXED | TYPEVALUE, Int),
    tp!(0x80, 4, Fixmap, 0, FIXED | CONTAINER | ASSOC, Map),
    tp!(0x90, 4, Fixarray, 0, FIXED | CONTAINER, Array),
    tp!(0xd9, 8, Str8, 1, KEY, Str),
    tp!(0xc4, 8, Bin8, 1, KEY, Str),
    tp!(0xcf, 8, Uint64, 8, FIXED, Int),
    tp!(0xd3, 8, Int64, 8, FIXED, Int),
    tp!(0xce, 8, Uint32, 4, FIXED, Int),
    tp!(0xd2, 8, Int32, 4, FIXED, Int),
    tp!(0xcb, 8, Float64, 8, FIXED, Float),
    tp!(0xca, 8, Float32, 4, FIXED, Float),
    tp!(0xc2, 8, False, 1, FIXED | TYPEVALUE, Bool),
    tp!(0xc3, 8, True, 1, FIXED | TYPEVALUE, Bool),
    tp!(0xcc, 8, Uint8, 1, FIXED, Int),
    tp!(0xcd, 8, Uint16, 2, FIXED, Int),
    tp!(0xd0, 8, Int8, 1, FIXED, Int),
    tp!(0xd1, 8, Int16, 2, FIXED, Int),
    tp!(0xc0, 8, Nil, 0, FIXED | TYPEVALUE, Null),
    tp!(0xda, 8, Str16, 2, KEY, Str),
    tp!(0xdb, 8, Str32, 4, KEY, Str),
    tp!(0xc5, 8, Bin16, 2, KEY, Str),
    tp!(0xc6, 8, Bin32, 4, KEY, Str),
    tp!(0xdc, 8, Array16, 2, CONTAINER, Array),
    tp!(0xdd, 8, Array32, 4, CONTAINER, Array),
    tp!(0xde, 8, Map16, 2, CONTAINER | ASSOC, Map),
    tp!(0xdf, 8, Map32, 4, CONTAINER | ASSOC, Map),
    tp!(0xc7, 8, Ext8, 1, EXT, Ignore),
    tp!(0xc8, 8, Ext16, 2, EXT, Ignore),
    tp!(0xc9, 8, Ext32, 4, EXT, Ignore),
    tp!(0xd4, 8, Fixext1, 1, FIXED | EXT, Ignore),
    tp!(0xd5, 8, Fixext2, 2, FIXED | EXT, Ignore),
    tp!(0xd6, 8, Fixext4, 4, FIXED | EXT, Ignore),
    tp!(0xd7, 8, Fixext8, 8, FIXED | EXT, Ignore),
    tp!(0xd8, 8, Fixext16, 16, FIXED | EXT, Ignore),
];

fn parser_for(t: u8) -> Option<&'static TypeParser> {
    PARSERS.iter().find(|p| {
        let shift = 8 - p.prefixlen as u32;
        (p.prefix as u32 >> shift) == (t as u32 >> shift)
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    ReadType = 0,
    StartAssoc,
    StartArray,
    ReadAssocKey,
    ReadAssocValue,
    FinishAssocValue,
    ReadArrayValue,
    FinishArrayValue,
    Error,
}

/// A container being filled (`struct ucl_stack`): the object, the number of
/// elements still expected, and the key it gets inserted under in its parent.
struct Frame {
    obj: Object,
    len: u64,
    key: Option<Vec<u8>>,
}

struct Decoder {
    stack: Vec<Frame>,
    /// `parser->cur_obj`: `None` after an ext value (C sets it to NULL).
    cur: Option<Object>,
    /// The last container popped off the stack (C's `cur_obj` after
    /// `ucl_msgpack_get_next_container`), i.e. the top object at the end.
    top: Option<Object>,
}

fn err(message: impl Into<String>) -> UclError {
    // C reports msgpack errors through `ucl_create_err` only: error code 0,
    // and the chunk position never moves (line 1, column 0).
    UclError::new(UclErrorCode::Ok, message, 1, 0)
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
}

impl Decoder {
    /// `ucl_msgpack_insert_object`.
    fn insert(&mut self, key: Option<&[u8]>, obj: Object) -> Result<(), UclError> {
        let frame = self.stack.last_mut().expect("insert needs a container");
        match &mut frame.obj {
            Object::Array(items) => items.push(obj),
            Object::Map(map) => match key {
                Some(k) if !k.is_empty() => map.insert_flagged(k.to_vec(), obj, false),
                _ => return Err(err("cannot insert object with no key")),
            },
            _ => return Err(err("bad container type")),
        }
        frame.len -= 1;
        Ok(())
    }

    /// Start a container: C inserts it into its parent at once (counting it
    /// there) and fills it in place; here it is attached when it is popped.
    fn start(&mut self, key: Option<&[u8]>, obj: Object, len: u64) -> Result<(), UclError> {
        // C has no depth limit here; the port caps nesting like its text
        // parser so emitting and dropping the result cannot overflow the stack.
        if self.stack.len() >= MAX_DEPTH {
            return Err(err(TOO_DEEP));
        }
        let mut parent_key = None;
        if let Some(parent) = self.stack.last_mut() {
            match &parent.obj {
                Object::Array(_) => {}
                Object::Map(_) => match key {
                    Some(k) if !k.is_empty() => parent_key = Some(k.to_vec()),
                    _ => return Err(err("cannot insert object with no key")),
                },
                _ => return Err(err("bad container type")),
            }
            parent.len -= 1;
        }
        self.stack.push(Frame {
            obj,
            len,
            key: parent_key,
        });
        Ok(())
    }

    /// `ucl_msgpack_get_next_container`: pop every finished container.
    fn next_container(&mut self) -> bool {
        while let Some(frame) = self.stack.last() {
            if frame.len != 0 {
                return true;
            }
            let frame = self.stack.pop().expect("frame exists");
            match self.stack.last_mut() {
                Some(parent) => match &mut parent.obj {
                    Object::Array(items) => items.push(frame.obj),
                    Object::Map(map) => map.insert_flagged(
                        frame.key.expect("map child has a key"),
                        frame.obj,
                        false,
                    ),
                    _ => unreachable!("containers are arrays or maps"),
                },
                None => self.top = Some(frame.obj),
            }
        }
        false
    }

    fn top_is_map(&self) -> bool {
        matches!(self.stack.last().map(|f| &f.obj), Some(Object::Map(_)))
    }

    /// The scalar parse functions (`ucl_msgpack_parse_*`): set `cur` and
    /// return the bytes consumed, or `None` for C's `-1`.
    fn scalar(&mut self, tp: &TypeParser, len: u64, data: &[u8]) -> Option<usize> {
        if len > data.len() as u64 {
            return None;
        }
        let len = len as usize;
        let (obj, used) = match tp.func {
            Func::Map | Func::Array => return Some(0),
            Func::Str => {
                let bytes = data[..len].to_vec();
                let binary = matches!(tp.fmt, Fmt::Bin8 | Fmt::Bin16 | Fmt::Bin32);
                let obj = if binary {
                    Object::Binary(bytes)
                } else {
                    Object::String(bytes)
                };
                (obj, len)
            }
            Func::Int => {
                let v = match tp.fmt {
                    Fmt::PositiveFixint => (data[0] & 0x7f) as i64,
                    Fmt::NegativeFixint => -((data[0] & 0x1f) as i64),
                    Fmt::Uint8 => data[0] as i64,
                    Fmt::Int8 => data[0] as i8 as i64,
                    Fmt::Int16 => be(&data[..2]) as u16 as i16 as i64,
                    Fmt::Uint16 => be(&data[..2]) as i64,
                    Fmt::Int32 => be(&data[..4]) as u32 as i32 as i64,
                    Fmt::Uint32 => be(&data[..4]) as i64,
                    _ => be(&data[..8]) as i64,
                };
                let used = match tp.fmt {
                    Fmt::PositiveFixint | Fmt::NegativeFixint => 1,
                    _ => tp.len as usize,
                };
                (Object::Integer(v), used)
            }
            Func::Float => {
                let v = if tp.fmt == Fmt::Float32 {
                    f32::from_bits(be(&data[..4]) as u32) as f64
                } else {
                    f64::from_bits(be(&data[..8]))
                };
                (Object::Float(Float::new(v)), tp.len as usize)
            }
            Func::Bool => (Object::Boolean(tp.fmt == Fmt::True), 1),
            Func::Null => (Object::Null, 1),
            Func::Ignore => {
                let used = match tp.fmt {
                    Fmt::Fixext1 => 2,
                    Fmt::Fixext2 => 3,
                    Fmt::Fixext4 => 5,
                    Fmt::Fixext8 => 9,
                    Fmt::Fixext16 => 17,
                    _ => len + 1,
                };
                self.cur = None;
                return Some(used);
            }
        };
        self.cur = Some(obj);
        Some(used)
    }
}

fn cannot_parse(tp: &TypeParser, len: u64) -> UclError {
    err(format!(
        "cannot parse type {} of len {}",
        tp.fmt as i32, len as u32
    ))
}

/// Parse a MessagePack document like `ucl_parse_msgpack` with
/// `UCL_DUPLICATE_APPEND`: C's error messages, error code 0, line 1, column 0.
/// Empty input is an empty object, as for an empty UCL chunk.
pub fn parse_msgpack(data: &[u8]) -> Result<Object, UclError> {
    if data.is_empty() {
        return Ok(Object::Map(crate::object::Map::new()));
    }
    let first = data[0];
    if (first & 0x80) != 0x80 && !(0xdc..=0xdf).contains(&first) {
        return Err(err("bad top level object for msgpack"));
    }
    let mut d = Decoder {
        stack: Vec::new(),
        cur: None,
        top: None,
    };
    let mut p = 0usize;
    let end = data.len();
    let mut state = State::ReadType;
    let mut next_state = State::Error;
    let mut tp: &TypeParser = &PARSERS[0];
    let mut len: u64 = 0;
    let mut key: Option<(usize, usize)> = None;

    while p < end {
        let remain = end - p;
        match state {
            State::ReadType => {
                tp = parser_for(data[p])
                    .ok_or_else(|| err(format!("unknown msgpack format: {:x}", data[p])))?;
                if tp.flags & FIXED != 0 {
                    if tp.len == 0 {
                        len = (data[p] & !tp.prefix) as u64;
                    } else {
                        if remain < tp.len as usize {
                            return Err(err(format!(
                                "not enough data remain to read object's length: {} remain, {} needed",
                                remain, tp.len
                            )));
                        }
                        len = tp.len as u64;
                    }
                    if tp.flags & TYPEVALUE == 0 {
                        p += 1;
                    } else {
                        len = 0;
                    }
                } else {
                    let remain = remain - 1;
                    if remain < tp.len as usize {
                        return Err(err(format!(
                            "not enough data remain to read object's length: {} remain, {} needed",
                            remain, tp.len
                        )));
                    }
                    p += 1;
                    len = be(&data[p..p + tp.len as usize]);
                    p += tp.len as usize;
                }
                state = if tp.flags & ASSOC != 0 {
                    State::StartAssoc
                } else if tp.flags & CONTAINER != 0 {
                    State::StartArray
                } else {
                    next_state
                };
            }
            State::StartAssoc | State::StartArray => {
                let assoc = state == State::StartAssoc;
                let obj = if assoc {
                    Object::Map(crate::object::Map::new())
                } else {
                    Object::Array(Vec::new())
                };
                let k = key.map(|(s, l)| &data[s..s + l]);
                d.start(k, obj, len)?;
                if assoc {
                    key = None;
                }
                state = if len > 0 {
                    next_state = if assoc {
                        State::ReadAssocKey
                    } else {
                        State::ReadArrayValue
                    };
                    State::ReadType
                } else if assoc {
                    State::FinishAssocValue
                } else {
                    State::FinishArrayValue
                };
            }
            State::ReadArrayValue | State::ReadAssocValue => {
                if d.stack.is_empty() {
                    return Err(err("read assoc value when no container represented"));
                }
                let used = d
                    .scalar(tp, len, &data[p..])
                    .ok_or_else(|| cannot_parse(tp, len))?;
                p += used;
                let assoc = state == State::ReadAssocValue;
                if let Some(obj) = d.cur.take() {
                    let k = if assoc {
                        key.map(|(s, l)| &data[s..s + l])
                    } else {
                        None
                    };
                    d.insert(k, obj)?;
                }
                if assoc {
                    key = None;
                }
                let finished = d.stack.last().map(|f| f.len == 0).unwrap_or(true);
                state = match (finished, assoc) {
                    (true, true) => State::FinishAssocValue,
                    (true, false) => State::FinishArrayValue,
                    (false, true) => {
                        next_state = State::ReadAssocKey;
                        State::ReadType
                    }
                    (false, false) => {
                        next_state = State::ReadArrayValue;
                        State::ReadType
                    }
                };
            }
            State::ReadAssocKey => {
                if tp.flags & KEY == 0 {
                    return Err(err(format!(
                        "bad type for key: {}, expected string",
                        tp.fmt as i32
                    )));
                }
                if len > remain as u64 || len == 0 {
                    return Err(err("too long or empty key"));
                }
                key = Some((p, len as usize));
                p += len as usize;
                state = State::ReadType;
                next_state = State::ReadAssocValue;
            }
            State::FinishAssocValue | State::FinishArrayValue => {
                if !d.next_container() {
                    return Err(err("empty container"));
                }
                next_state = if d.top_is_map() {
                    State::ReadAssocKey
                } else {
                    State::ReadArrayValue
                };
                state = State::ReadType;
            }
            State::Error => return Err(err("invalid state machine state")),
        }
    }

    match state {
        State::StartArray | State::StartAssoc => {
            if len != 0 {
                return Err(err(format!(
                    "invalid non-empty container at the end; len={len}"
                )));
            }
            if d.stack.is_empty() {
                return Err(err("read assoc value when no container represented"));
            }
            let obj = if state == State::StartArray {
                Object::Array(Vec::new())
            } else {
                Object::Map(crate::object::Map::new())
            };
            let k = key.map(|(s, l)| &data[s..s + l]);
            d.start(k, obj, 0)?;
        }
        State::ReadArrayValue | State::ReadAssocValue => {
            if len != 0 {
                return Err(err("unfinished value at the end"));
            }
            if d.stack.is_empty() {
                return Err(err("read assoc value when no container represented"));
            }
            d.scalar(tp, len, &data[p..])
                .ok_or_else(|| cannot_parse(tp, len))?;
            if let Some(obj) = d.cur.take() {
                // C inserts this last value without its key.
                d.insert(None, obj)?;
            }
        }
        State::FinishArrayValue | State::FinishAssocValue | State::ReadType => {}
        other => {
            return Err(err(format!(
                "invalid state machine finishing state: {}",
                other as i32
            )));
        }
    }

    if d.next_container() {
        return Err(err("incomplete container"));
    }
    d.top
        .ok_or_else(|| err("read assoc value when no container represented"))
}

/// A cursor over MessagePack bytes.
pub struct MpCursor<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> MpCursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            depth: 0,
        }
    }

    fn need(&self, n: usize) -> bool {
        self.pos + n <= self.data.len()
    }

    fn u8(&mut self) -> Option<u8> {
        if self.need(1) {
            let c = self.data[self.pos];
            self.pos += 1;
            Some(c)
        } else {
            None
        }
    }

    fn u16(&mut self) -> Option<u16> {
        if self.need(2) {
            let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
            self.pos += 2;
            Some(v)
        } else {
            None
        }
    }

    fn u32(&mut self) -> Option<u32> {
        if self.need(4) {
            let v = u32::from_be_bytes([
                self.data[self.pos],
                self.data[self.pos + 1],
                self.data[self.pos + 2],
                self.data[self.pos + 3],
            ]);
            self.pos += 4;
            Some(v)
        } else {
            None
        }
    }

    fn u64(&mut self) -> Option<u64> {
        if self.need(8) {
            let v = u64::from_be_bytes([
                self.data[self.pos],
                self.data[self.pos + 1],
                self.data[self.pos + 2],
                self.data[self.pos + 3],
                self.data[self.pos + 4],
                self.data[self.pos + 5],
                self.data[self.pos + 6],
                self.data[self.pos + 7],
            ]);
            self.pos += 8;
            Some(v)
        } else {
            None
        }
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.need(n) {
            let b = &self.data[self.pos..self.pos + n];
            self.pos += n;
            Some(b)
        } else {
            None
        }
    }
}

/// Decode one MessagePack value leniently: top-level scalars, empty input
/// rejected, trailing bytes ignored. This is not C's parser (see
/// [`parse_msgpack`] for that); it backs the value round-trip unit tests.
pub fn decode_value(data: &[u8]) -> Option<Object> {
    let mut cur = MpCursor::new(data);
    decode_from(&mut cur)
}

fn decode_from(cur: &mut MpCursor) -> Option<Object> {
    let marker = cur.u8()?;
    match marker {
        MP_NIL => Some(Object::Null),
        MP_FALSE => Some(Object::Boolean(false)),
        MP_TRUE => Some(Object::Boolean(true)),
        MP_FLOAT32 => {
            let b = cur.bytes(4)?;
            Some(Object::Float(Float::new(
                f32::from_be_bytes([b[0], b[1], b[2], b[3]]).into(),
            )))
        }
        MP_FLOAT64 => {
            let b = cur.bytes(8)?;
            Some(Object::Float(Float::new(f64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))))
        }
        MP_UINT8 => cur.u8().map(|v| Object::Integer(v as i64)),
        MP_UINT16 => cur.u16().map(|v| Object::Integer(v as i64)),
        MP_UINT32 => cur.u32().map(|v| Object::Integer(v as i64)),
        MP_UINT64 => cur.u64().map(|v| Object::Integer(v as i64)),
        MP_INT8 => cur.u8().map(|v| Object::Integer(v as i8 as i64)),
        MP_INT16 => cur.u16().map(|v| Object::Integer(v as i16 as i64)),
        MP_INT32 => cur.u32().map(|v| Object::Integer(v as i32 as i64)),
        MP_INT64 => cur.u64().map(|v| Object::Integer(v as i64)),
        MP_STR8 => {
            let n = cur.u8()? as usize;
            let b = cur.bytes(n)?;
            Some(Object::String(b.to_vec()))
        }
        MP_STR16 => {
            let n = cur.u16()? as usize;
            let b = cur.bytes(n)?;
            Some(Object::String(b.to_vec()))
        }
        MP_STR32 => {
            let n = cur.u32()? as usize;
            let b = cur.bytes(n)?;
            Some(Object::String(b.to_vec()))
        }
        m @ 0xa0..=0xbf => {
            let n = (m & 0x1f) as usize;
            let b = cur.bytes(n)?;
            Some(Object::String(b.to_vec()))
        }
        MP_BIN8 | MP_BIN16 | MP_BIN32 => {
            let n = match marker {
                MP_BIN8 => cur.u8()? as usize,
                MP_BIN16 => cur.u16()? as usize,
                MP_BIN32 => cur.u32()? as usize,
                _ => return None,
            };
            let b = cur.bytes(n)?;
            Some(Object::String(b.to_vec()))
        }
        m if m <= 0x7f => Some(Object::Integer(m as i64)),
        m if m >= 0xe0 => {
            // C's nonstandard negative fixint decoding: `-(byte & 0x1f)`.
            Some(Object::Integer(-((m & 0x1f) as i64)))
        }
        m @ 0x90..=0x9f => {
            let n = (m & 0x0f) as usize;
            decode_array(cur, n)
        }
        MP_ARRAY16 => {
            let n = cur.u16()? as usize;
            decode_array(cur, n)
        }
        MP_ARRAY32 => {
            let n = cur.u32()? as usize;
            decode_array(cur, n)
        }
        m @ 0x80..=0x8f => {
            let n = (m & 0x0f) as usize;
            decode_map(cur, n)
        }
        MP_MAP16 => {
            let n = cur.u16()? as usize;
            decode_map(cur, n)
        }
        MP_MAP32 => {
            let n = cur.u32()? as usize;
            decode_map(cur, n)
        }
        _ => None,
    }
}

fn decode_array(cur: &mut MpCursor, n: usize) -> Option<Object> {
    if cur.depth >= MAX_DEPTH {
        return None;
    }
    cur.depth += 1;
    // Every element takes at least one byte: never reserve more than remains.
    let mut arr = Vec::with_capacity(n.min(cur.data.len() - cur.pos));
    for _ in 0..n {
        arr.push(decode_from(cur)?);
    }
    cur.depth -= 1;
    Some(Object::Array(arr))
}

fn decode_map(cur: &mut MpCursor, n: usize) -> Option<Object> {
    if cur.depth >= MAX_DEPTH {
        return None;
    }
    cur.depth += 1;
    let mut map = crate::object::Map::new();
    for _ in 0..n {
        let k = decode_from(cur)?;
        let v = decode_from(cur)?;
        match k {
            Object::String(ref s) => map.insert(s.as_slice(), v),
            _ => return None,
        }
    }
    cur.depth -= 1;
    Some(Object::Map(map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::{Map, Object};

    #[test]
    fn msgpack_round_trip_integers() {
        for v in [
            0i64, 1, 127, 128, 255, 256, 65535, 65536, -1, -32, -33, -128, 1000000,
        ] {
            let mut out = Vec::new();
            encode_value(&Object::Integer(v), &mut out);
            let decoded = decode_value(&out).unwrap();
            assert_eq!(decoded, Object::Integer(v), "round trip of {v}");
        }
    }

    #[test]
    fn msgpack_round_trip_strings() {
        let long = "repeat".repeat(40);
        for s in [
            "",
            "hello",
            "A string with spaces",
            "unicode 😎",
            long.as_str(),
        ] {
            let mut out = Vec::new();
            encode_value(&Object::String(s.into()), &mut out);
            let decoded = decode_value(&out).unwrap();
            assert_eq!(decoded, Object::String(s.into()), "round trip of {s:?}");
        }
    }

    #[test]
    fn msgpack_round_trip_map() {
        let mut m = Map::new();
        m.insert("a", Object::Integer(1));
        m.insert("b", Object::String("two".into()));
        let arr = vec![Object::Integer(10), Object::Boolean(true)];
        m.insert("arr", Object::Array(arr));
        let obj = Object::Map(m);
        let mut out = Vec::new();
        encode_value(&obj, &mut out);
        assert_eq!(decode_value(&out), Some(obj));
    }

    #[test]
    fn msgpack_malformed_is_none() {
        assert!(decode_value(&[0xc1]).is_none()); // invalid marker
        assert!(decode_value(&[0xca]).is_none()); // truncated float32
        assert!(decode_value(&[]).is_none());
    }
}
