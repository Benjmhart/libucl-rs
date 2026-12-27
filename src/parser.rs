//! UCL / JSON parser: a port of upstream `ucl_parser.c`'s chunk state machine.
//!
//! The functions mirror their C counterparts (`ucl_state_machine`,
//! `ucl_parse_key`, `ucl_parse_value`, `ucl_parse_after_value`,
//! `ucl_lex_json_string`, `ucl_lex_squoted_string`,
//! `ucl_parse_multiline_string`, `ucl_skip_comments`, `ucl_maybe_parse_number`,
//! the variable expansion helpers, `ucl_parser_add_container` and
//! `ucl_parser_process_object_element`) including C's split between the local
//! cursor `p` and the chunk position, line/column tracking
//! (`ucl_chunk_skipc`) and error text (`ucl_set_err`). Objects are built in an
//! arena (C's linked objects) and converted to [`Object`] at the end.
//!
//! Macros (`.include`/`.priority`/`.load`/`.inherit`) are out of scope: with
//! macros disabled a leading `.` is a key error exactly as in C; with macros
//! enabled a macro is reported as an error.

use crate::chartable::{flag, test};
use crate::error::{UclError, UclErrorCode, UclResult};
use crate::object::{Float, Map, Object};
use std::collections::HashMap;

const STACK_HAS_OBRACE: u8 = 1;
const STACK_AUTOMATIC: u8 = 2;

/// ponytail: C has no depth limit for value containers; the arena-to-Object
/// conversion, the emitters and `Drop` recurse, so cap the container stack to
/// stay inside a 2 MiB thread stack. Raise it with an iterative emitter.
pub(crate) const MAX_DEPTH: usize = 1024;

/// Upstream's built-in macros (`ucl_parser_new`).
const KNOWN_MACROS: &[&[u8]] = &[
    b"include",
    b"try_include",
    b"includes",
    b"priority",
    b"load",
    b"inherit",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Init,
    Key,
    KeyObrace,
    Value,
    AfterValue,
    MacroName,
    Error,
}

#[derive(Clone, Copy)]
enum StrKind {
    Plain,
    Squoted,
    Multiline,
}

#[derive(Default)]
struct ObjVal {
    /// One implicit-array chain per distinct key, in insertion order.
    entries: Vec<Vec<usize>>,
    /// Lookup key (lowercased when keys are case-insensitive) -> entry.
    index: HashMap<Vec<u8>, usize>,
}

enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(Vec<u8>, StrKind),
    Arr(Vec<usize>),
    Obj(ObjVal),
}

struct Node {
    key: Vec<u8>,
    escape_key: bool,
    val: Val,
}

/// `struct ucl_stack`.
struct Frame {
    node: usize,
    level: u32,
    line: u32,
    flags: u8,
}

/// The result of `ucl_maybe_parse_number`.
enum NumErr {
    Inval,
    Range,
}

/// The parser state.
pub struct Parser {
    input: Vec<u8>,
    pos: usize,
    line: u32,
    column: u32,
    state: State,
    prev_state: State,
    nodes: Vec<Node>,
    stack: Vec<Frame>,
    top: Option<usize>,
    cur: Option<usize>,
    err: Option<String>,
    err_code: UclErrorCode,
    error: Option<UclError>,
    next_key: bool,
    end_of_object: bool,
    disable_macro: bool,
    lowercase_keys: bool,
    variables: Vec<(Vec<u8>, Vec<u8>)>,
    var_index: HashMap<Vec<u8>, usize>,
}

fn is_atom_end(c: u8) -> bool {
    test(c, flag::VALUE_END)
}

fn is_comment(c1: u8, c2: u8) -> bool {
    (c1 == b'/' && c2 == b'*') || c1 == b'#'
}

/// C's `ucl_maybe_parse_boolean`.
fn maybe_parse_boolean(s: &[u8]) -> Option<bool> {
    let lower = s.to_ascii_lowercase();
    match lower.as_slice() {
        b"false" | b"off" | b"no" => Some(false),
        b"true" | b"yes" | b"on" => Some(true),
        _ => None,
    }
}

/// C's `ucl_unescape_json_string`. Bytes past the end read as C's NUL
/// terminator.
fn unescape_json(s: &[u8]) -> Vec<u8> {
    let mut len = s.len();
    if len <= 1 {
        return s.to_vec();
    }
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut t = Vec::with_capacity(len);
    let mut h = 0usize;
    while len > 0 {
        if at(h) == b'\\' {
            h += 1;
            if len == 1 {
                len -= 1;
                t.push(b'\\');
                continue;
            }
            match at(h) {
                b'n' => t.push(b'\n'),
                b'r' => t.push(b'\r'),
                b'b' => t.push(0x08),
                b't' => t.push(b'\t'),
                b'f' => t.push(0x0c),
                b'\\' => t.push(b'\\'),
                b'"' => t.push(b'"'),
                b'u' => {
                    let mut uval: u32 = 0;
                    h += 1;
                    len -= 1;
                    if len > 3 {
                        for i in 0..4 {
                            uval <<= 4;
                            let d = at(h + i);
                            match d {
                                b'0'..=b'9' => uval += (d - b'0') as u32,
                                b'a'..=b'f' => uval += (d - b'a' + 10) as u32,
                                b'A'..=b'F' => uval += (d - b'A' + 10) as u32,
                                _ => break,
                            }
                        }
                        if uval < 0x80 {
                            t.push(uval as u8);
                        } else if uval < 0x800 {
                            t.push((0xC0 + ((uval & 0x7C0) >> 6)) as u8);
                            t.push((0x80 + (uval & 0x03F)) as u8);
                        } else if uval < 0x10000 {
                            t.push((0xE0 + ((uval & 0xF000) >> 12)) as u8);
                            t.push((0x80 + ((uval & 0x0FC0) >> 6)) as u8);
                            t.push((0x80 + (uval & 0x003F)) as u8);
                        } else {
                            t.push(b'?');
                        }
                        h += 4;
                        len -= 4;
                        len = len.saturating_sub(1);
                        continue;
                    } else {
                        t.push(b'u');
                    }
                }
                other => t.push(other),
            }
            h += 1;
            len -= 1;
        } else {
            t.push(at(h));
            h += 1;
        }
        len = len.saturating_sub(1);
    }
    t
}

/// C's `ucl_unescape_squoted_string`.
fn unescape_squoted(s: &[u8]) -> Vec<u8> {
    let mut len = s.len();
    if len <= 1 {
        return s.to_vec();
    }
    let at = |i: usize| s.get(i).copied().unwrap_or(0);
    let mut t = Vec::with_capacity(len);
    let mut h = 0usize;
    while len > 0 {
        if at(h) == b'\\' {
            h += 1;
            if len == 1 {
                len -= 1;
                t.push(b'\\');
                continue;
            }
            match at(h) {
                b'\'' => t.push(b'\''),
                b'\n' => {}
                b'\r' => {
                    if len > 1 && at(h + 1) == b'\n' {
                        h += 1;
                        len -= 1;
                    }
                }
                other => {
                    t.push(b'\\');
                    t.push(other);
                }
            }
            h += 1;
            len -= 1;
        } else {
            t.push(at(h));
            h += 1;
        }
        len = len.saturating_sub(1);
    }
    t
}

/// glibc `strtod` over a buffer holding `[-]digits[.digits][e[+-]digits]`
/// fragments: parse the longest valid prefix. Returns (value, consumed,
/// ERANGE).
fn strtod_prefix(s: &[u8]) -> (f64, usize, bool) {
    let mut i = 0;
    let mut text = String::new();
    if s.first() == Some(&b'-') {
        text.push('-');
        i = 1;
    }
    let int_start = i;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = &s[int_start..i];
    let mut frac_digits: &[u8] = &[];
    if i < s.len() && s[i] == b'.' {
        let fs = i + 1;
        let mut j = fs;
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
        if !int_digits.is_empty() || j > fs {
            frac_digits = &s[fs..j];
            i = j;
        }
    }
    if int_digits.is_empty() && frac_digits.is_empty() {
        return (0.0, 0, false);
    }
    let mut exp_text = String::new();
    if i < s.len() && (s[i] == b'e' || s[i] == b'E') {
        let mut j = i + 1;
        let mut sign = "";
        if j < s.len() && (s[j] == b'+' || s[j] == b'-') {
            sign = if s[j] == b'-' { "-" } else { "" };
            j += 1;
        }
        let es = j;
        while j < s.len() && s[j].is_ascii_digit() {
            j += 1;
        }
        if j > es {
            exp_text = format!("e{sign}{}", String::from_utf8_lossy(&s[es..j]));
            i = j;
        }
    }
    let digits = |d: &[u8]| -> String {
        if d.is_empty() {
            "0".into()
        } else {
            String::from_utf8_lossy(d).into_owned()
        }
    };
    text.push_str(&digits(int_digits));
    text.push('.');
    text.push_str(&digits(frac_digits));
    text.push_str(&exp_text);
    let v: f64 = text.parse().unwrap_or(0.0);
    let nonzero = int_digits.iter().chain(frac_digits).any(|&d| d != b'0');
    let erange = v.is_infinite() || (nonzero && v.abs() < f64::MIN_POSITIVE);
    (v, i, erange)
}

/// C's `(int64_t) double` on x86-64 (`cvttsd2si`): out of range gives
/// `INT64_MIN`.
fn c_f64_to_i64(v: f64) -> i64 {
    if v.is_nan() || v >= -(i64::MIN as f64) || v < i64::MIN as f64 {
        i64::MIN
    } else {
        v as i64
    }
}

/// C's `ucl_lex_num_multiplier`.
fn num_multiplier(c: u8, is_bytes: bool) -> i64 {
    match c.to_ascii_lowercase() {
        b'm' if is_bytes => 1024 * 1024,
        b'm' => 1000 * 1000,
        b'k' if is_bytes => 1024,
        b'k' => 1000,
        b'g' if is_bytes => 1024 * 1024 * 1024,
        b'g' => 1000 * 1000 * 1000,
        _ => 1,
    }
}

/// C's `ucl_lex_time_multiplier`.
fn time_multiplier(c: u8) -> f64 {
    match c.to_ascii_lowercase() {
        b'm' => 60.0,
        b'h' => 3600.0,
        b'd' => 86400.0,
        b'w' => 604800.0,
        b'y' => 31536000.0,
        _ => 1.0,
    }
}

/// Port of C's `ucl_maybe_parse_number` over `b[start..end]` (allow_double
/// and allow_time on, number_bytes off, as `ucl_lex_number` calls it).
/// Returns the value and the position after it.
fn maybe_parse_number(b: &[u8], start: usize, end: usize) -> Result<(Val, usize), NumErr> {
    let mut p = start;
    let mut c = start;
    let (mut got_dot, mut got_exp, mut need_double) = (false, false, false);
    let (mut is_time, mut valid_start, mut is_hex) = (false, false, false);
    let mut allow_double = true;
    let number_bytes = false;
    let allow_time = true;
    let mut is_neg = false;
    let mut dv: f64 = 0.0;
    let mut lv: i64 = 0;

    if b[p] == b'-' {
        is_neg = true;
        c += 1;
        p += 1;
    }
    while p < end {
        let ch = b[p];
        if is_hex && ch.is_ascii_hexdigit() {
            p += 1;
        } else if ch.is_ascii_digit() {
            valid_start = true;
            p += 1;
        } else if !is_hex && (ch == b'x' || ch == b'X') {
            is_hex = true;
            allow_double = false;
            c = p + 1;
            p += 1;
        } else if allow_double {
            if p == c {
                return Err(NumErr::Inval);
            } else if ch == b'.' {
                if got_dot {
                    return Err(NumErr::Inval);
                }
                got_dot = true;
                need_double = true;
                p += 1;
            } else if ch == b'e' || ch == b'E' {
                if got_exp {
                    return Err(NumErr::Inval);
                }
                got_exp = true;
                need_double = true;
                p += 1;
                if p >= end {
                    return Err(NumErr::Inval);
                }
                if !b[p].is_ascii_digit() && b[p] != b'+' && b[p] != b'-' {
                    return Err(NumErr::Inval);
                }
                p += 1;
            } else {
                break;
            }
        } else if !allow_double && ch == b'.' {
            return Err(NumErr::Inval);
        } else {
            break;
        }
    }

    if !valid_start || p == c {
        return Err(NumErr::Inval);
    }
    if p - c + 1 >= 128 {
        // C's `numbuf[128]`.
        return Err(NumErr::Inval);
    }
    let mut numbuf = Vec::with_capacity(p - c + 1);
    if is_neg {
        numbuf.push(b'-');
    }
    numbuf.extend_from_slice(&b[c..p]);

    let consumed;
    if need_double {
        let (v, n, erange) = strtod_prefix(&numbuf);
        if erange {
            return Err(NumErr::Range);
        }
        dv = v;
        consumed = n;
    } else {
        // numbuf is `[-]digits` (hex digits for hex): strtoimax takes it all.
        let text = String::from_utf8_lossy(&numbuf).into_owned();
        match i64::from_str_radix(&text, if is_hex { 16 } else { 10 }) {
            Ok(v) => lv = v,
            Err(_) => return Err(NumErr::Range),
        }
        consumed = numbuf.len();
    }

    let endptr = c + consumed - is_neg as usize;
    let at = |i: usize| if i < end { b[i] } else { 0 };
    'set_obj: {
        if endptr >= end {
            p = end;
            break 'set_obj;
        }
        if is_atom_end(b[endptr]) || b[endptr] == 0 {
            p = endptr;
            break 'set_obj;
        }
        if endptr != start {
            p = endptr;
            match b[p] {
                b'm' | b'M' | b'g' | b'G' | b'k' | b'K' => {
                    if end - p >= 2 {
                        if b[p + 1] == b's' || b[p + 1] == b'S' {
                            // Milliseconds
                            if !need_double {
                                need_double = true;
                                dv = lv as f64;
                            }
                            is_time = true;
                            if b[p] == b'm' || b[p] == b'M' {
                                dv /= 1000.0;
                            } else {
                                dv *= num_multiplier(b[p], false) as f64;
                            }
                            p += 2;
                            if end - p > 0 && !is_atom_end(b[p]) {
                                return Err(NumErr::Inval);
                            }
                            break 'set_obj;
                        } else if number_bytes || b[p + 1] == b'b' || b[p + 1] == b'B' {
                            // Bytes
                            if need_double {
                                need_double = false;
                                lv = c_f64_to_i64(dv);
                            }
                            lv = lv.wrapping_mul(num_multiplier(b[p], true));
                            p += 2;
                            if end - p > 0 && !is_atom_end(b[p]) {
                                return Err(NumErr::Inval);
                            }
                            break 'set_obj;
                        } else if is_atom_end(b[p + 1]) {
                            if need_double {
                                dv *= num_multiplier(b[p], false) as f64;
                            } else {
                                lv = lv.wrapping_mul(num_multiplier(b[p], number_bytes));
                            }
                            p += 1;
                            break 'set_obj;
                        } else if allow_time
                            && end - p >= 3
                            && b[p].eq_ignore_ascii_case(&b'm')
                            && b[p + 1].eq_ignore_ascii_case(&b'i')
                            && b[p + 2].eq_ignore_ascii_case(&b'n')
                        {
                            // Minutes
                            if !need_double {
                                need_double = true;
                                dv = lv as f64;
                            }
                            is_time = true;
                            dv *= 60.0;
                            p += 3;
                            if end - p > 0 && !is_atom_end(b[p]) {
                                return Err(NumErr::Inval);
                            }
                            break 'set_obj;
                        }
                    } else {
                        if need_double {
                            dv *= num_multiplier(b[p], false) as f64;
                        } else {
                            lv = lv.wrapping_mul(num_multiplier(b[p], number_bytes));
                        }
                        p += 1;
                        if end - p > 0 && !is_atom_end(b[p]) {
                            return Err(NumErr::Inval);
                        }
                        break 'set_obj;
                    }
                }
                b'S' | b's' => {
                    if allow_time && (p == end - 1 || is_atom_end(at(p + 1))) {
                        if !need_double {
                            need_double = true;
                            dv = lv as f64;
                        }
                        p += 1;
                        is_time = true;
                        break 'set_obj;
                    }
                }
                b'h' | b'H' | b'd' | b'D' | b'w' | b'W' | b'Y' | b'y' => {
                    if allow_time && (p == end - 1 || is_atom_end(at(p + 1))) {
                        if !need_double {
                            need_double = true;
                            dv = lv as f64;
                        }
                        is_time = true;
                        dv *= time_multiplier(b[p]);
                        p += 1;
                        break 'set_obj;
                    }
                }
                b'\t' | b' ' => {
                    while p < end && test(b[p], flag::WHITESPACE) {
                        p += 1;
                    }
                    if p == end || is_atom_end(b[p]) {
                        break 'set_obj;
                    }
                }
                _ => {}
            }
        }
        return Err(NumErr::Inval);
    }

    let val = if allow_double && (need_double || is_time) {
        Val::Float(dv)
    } else {
        Val::Int(lv)
    };
    Ok((val, p))
}

impl Parser {
    /// Create a new parser.
    pub fn new(disable_macro: bool, lowercase_keys: bool) -> Self {
        Self {
            input: Vec::new(),
            pos: 0,
            line: 1,
            column: 0,
            state: State::Init,
            prev_state: State::Init,
            nodes: Vec::new(),
            stack: Vec::new(),
            top: None,
            cur: None,
            err: None,
            err_code: UclErrorCode::Ok,
            error: None,
            next_key: false,
            end_of_object: false,
            disable_macro,
            lowercase_keys,
            variables: Vec::new(),
            var_index: HashMap::new(),
        }
    }

    /// Register a variable (`$NAME` / `${NAME}` -> value), replacing the
    /// value of an existing variable like `ucl_parser_register_variable`.
    pub fn register_variable(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into().into_bytes();
        let value = value.into().into_bytes();
        match self.var_index.get(&name) {
            Some(&i) => self.variables[i].1 = value,
            None => {
                self.var_index.insert(name.clone(), self.variables.len());
                self.variables.push((name, value));
            }
        }
    }

    /// Parse the whole input as a single document (one C chunk with
    /// `UCL_DUPLICATE_APPEND` and priority 0).
    pub fn parse(&mut self, input: &[u8]) -> UclResult<Object> {
        self.input = input.to_vec();
        self.pos = 0;
        self.line = 1;
        self.column = 0;
        self.state = State::Init;
        self.prev_state = State::Init;
        self.nodes.clear();
        self.stack.clear();
        self.top = None;
        self.cur = None;
        self.err = None;
        self.err_code = UclErrorCode::Ok;
        self.error = None;
        self.next_key = false;
        self.end_of_object = false;

        if !self.input.is_empty() {
            self.state_machine();
        }
        if let Some(message) = self.err.take() {
            let err = UclError::new(self.err_code, message, self.line, self.column);
            self.error = Some(err.clone());
            return Err(err);
        }
        let result = match self.top {
            Some(top) => self.build(top),
            None => Object::Map(Map::new()),
        };
        self.nodes.clear();
        self.stack.clear();
        Ok(result)
    }

    /// Whether parsing produced an error.
    pub fn has_error(&self) -> bool {
        self.error.is_some()
    }

    /// The error produced by parsing, if any.
    pub fn error(&self) -> Option<&UclError> {
        self.error.as_ref()
    }

    /// Current line number (1-based), like `ucl_parser_get_linenum`.
    pub fn line(&self) -> u32 {
        self.line
    }

    /// Current column number, like `ucl_parser_get_column`.
    pub fn column(&self) -> u32 {
        self.column
    }

    // ----- helpers -----

    fn end(&self) -> usize {
        self.input.len()
    }

    /// The byte at `i`, or C's NUL terminator past the end.
    fn at(&self, i: usize) -> u8 {
        self.input.get(i).copied().unwrap_or(0)
    }

    fn remain(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    /// `ucl_chunk_skipc`.
    fn skipc(&mut self, p: &mut usize) {
        if *p == self.input.len() {
            return;
        }
        if self.input[*p] == b'\n' {
            self.line += 1;
            self.column = 0;
        } else {
            self.column += 1;
        }
        *p += 1;
        self.pos += 1;
    }

    /// `ucl_set_err`.
    fn set_err(&mut self, code: UclErrorCode, msg: &str) {
        if self.err.is_none() {
            let text = if self.pos < self.input.len() {
                let ch = self.input[self.pos];
                if (0x21..=0x7e).contains(&ch) {
                    format!(
                        "error while parsing <unknown>: line: {}, column: {} - '{}', character: '{}'",
                        self.line, self.column, msg, ch as char
                    )
                } else {
                    format!(
                        "error while parsing <unknown>: line: {}, column: {} - '{}', character: '0x{:02x}'",
                        self.line, self.column, msg, ch
                    )
                }
            } else {
                format!("error while parsing <unknown>: at the end of chunk: {msg}")
            };
            self.err = Some(text);
        }
        self.err_code = code;
        self.state = State::Error;
    }

    /// `ucl_create_err`: the first message wins; no code or state change.
    fn create_err(&mut self, msg: String) {
        if self.err.is_none() {
            self.err = Some(msg);
        }
    }

    fn new_node(&mut self, val: Val) -> usize {
        self.nodes.push(Node {
            key: Vec::new(),
            escape_key: false,
            val,
        });
        self.nodes.len() - 1
    }

    fn top_is_object(&self) -> bool {
        self.stack
            .last()
            .is_some_and(|st| matches!(self.nodes[st.node].val, Val::Obj(_)))
    }

    fn top_is_array(&self) -> bool {
        self.stack
            .last()
            .is_some_and(|st| matches!(self.nodes[st.node].val, Val::Arr(_)))
    }

    /// Convert the arena tree rooted at `id` into an [`Object`] iteratively so
    /// deeply nested documents never overflow the call stack.
    fn build(&mut self, root: usize) -> Object {
        enum Frame {
            Enter(usize),
            FinishArray(usize),
            FinishMap(usize, Vec<(Vec<u8>, bool)>, bool),
        }
        let mut work = vec![Frame::Enter(root)];
        let mut values: Vec<Object> = Vec::new();
        let caseless = self.lowercase_keys;

        while let Some(frame) = work.pop() {
            match frame {
                Frame::Enter(id) => {
                    let val = std::mem::replace(&mut self.nodes[id].val, Val::Null);
                    match val {
                        Val::Null => values.push(Object::Null),
                        Val::Bool(b) => values.push(Object::Boolean(b)),
                        Val::Int(i) => values.push(Object::Integer(i)),
                        Val::Float(f) => values.push(Object::Float(Float::new(f))),
                        Val::Str(s, StrKind::Plain) => values.push(Object::String(s)),
                        Val::Str(s, StrKind::Squoted) => values.push(Object::SquotedString(s)),
                        Val::Str(s, StrKind::Multiline) => values.push(Object::MultilineString(s)),
                        Val::Arr(items) => {
                            let len = items.len();
                            work.push(Frame::FinishArray(len));
                            for nid in items.into_iter().rev() {
                                work.push(Frame::Enter(nid));
                            }
                        }
                        Val::Obj(obj) => {
                            let mut meta = Vec::new();
                            let mut child_ids = Vec::new();
                            for chain in obj.entries {
                                for nid in chain {
                                    let key = std::mem::take(&mut self.nodes[nid].key);
                                    let escape = self.nodes[nid].escape_key;
                                    meta.push((key, escape));
                                    child_ids.push(nid);
                                }
                            }
                            work.push(Frame::FinishMap(meta.len(), meta, caseless));
                            for nid in child_ids.into_iter().rev() {
                                work.push(Frame::Enter(nid));
                            }
                        }
                    }
                }
                Frame::FinishArray(len) => {
                    let start = values.len() - len;
                    let items = values.drain(start..).collect();
                    values.push(Object::Array(items));
                }
                Frame::FinishMap(len, meta, caseless) => {
                    let start = values.len() - len;
                    let mut map = Map::with_capacity(len);
                    map.set_caseless(caseless);
                    for ((key, escape), value) in meta.into_iter().zip(values.drain(start..)) {
                        map.insert_flagged(key, value, escape);
                    }
                    values.push(Object::Map(map));
                }
            }
        }
        values.pop().expect("root object was built")
    }

    // ----- variables (ucl_check_variable* / ucl_expand_*) -----

    /// `ucl_check_variable_safe` (no variable handler).
    fn check_variable_safe(
        &self,
        src: &[u8],
        ptr: usize,
        remain: usize,
        out_len: &mut usize,
        strict: bool,
        found: &mut bool,
    ) -> usize {
        for (var, value) in &self.variables {
            let fits = if strict {
                remain == var.len()
            } else {
                remain >= var.len()
            };
            if fits && &src[ptr..ptr + var.len()] == var.as_slice() {
                *out_len += value.len();
                *found = true;
                return ptr + var.len();
            }
        }
        ptr
    }

    /// `ucl_check_variable`; `ptr` is just after the `$`.
    fn check_variable(
        &self,
        src: &[u8],
        ptr: usize,
        out_len: &mut usize,
        vars_found: &mut bool,
    ) -> usize {
        let end = src.len();
        let mut ret = ptr;
        let mut found = false;
        if src[ptr] == b'{' {
            let mut p = ptr + 1;
            while p < end {
                if src[p] == b'}' {
                    ret = self.check_variable_safe(
                        src,
                        ptr + 1,
                        p - ptr - 1,
                        out_len,
                        true,
                        &mut found,
                    );
                    if found {
                        ret += 1;
                        *vars_found = true;
                    } else {
                        *out_len += 2;
                    }
                    break;
                }
                p += 1;
            }
            if p == end {
                *out_len += 1;
            }
        } else if src[ptr] != b'$' {
            ret = self.check_variable_safe(src, ptr, end - ptr, out_len, false, &mut found);
            if found {
                *vars_found = true;
            } else {
                *out_len += 1;
            }
        } else {
            ret += 1;
            *out_len += 1;
        }
        ret
    }

    /// `ucl_expand_single_variable`; `ptr` is at the `$`, `out_len` is the
    /// space left in the destination.
    fn expand_single_variable(
        &self,
        src: &[u8],
        ptr: usize,
        d: &mut Vec<u8>,
        out_len: usize,
    ) -> usize {
        let mut in_len = src.len() - ptr;
        let mut p = ptr + 1;
        let mut ret = ptr + 1;
        let mut strict = false;
        let mut found = false;
        in_len -= 1;
        if src[p] == b'$' {
            d.push(b'$');
            return p + 1;
        } else if src[p] == b'{' {
            p += 1;
            in_len -= 1;
            strict = true;
            ret += 2;
        }
        for (var, value) in &self.variables {
            if out_len >= value.len()
                && in_len >= var.len() + strict as usize
                && &src[p..p + var.len()] == var.as_slice()
                && (!strict || src[p + var.len()] == b'}')
            {
                d.extend_from_slice(value);
                ret += var.len();
                found = true;
                break;
            }
        }
        if !found {
            if strict && out_len >= 2 {
                d.extend_from_slice(&src[ptr..ptr + 2]);
                ret -= 1;
            } else {
                d.push(src[ptr]);
            }
        }
        ret
    }

    /// `ucl_expand_variable`: `None` when nothing is expanded.
    fn expand_variable(&self, src: &[u8]) -> Option<Vec<u8>> {
        if self.disable_macro {
            return None;
        }
        let end = src.len();
        let mut p = 0;
        let mut out_len = 0usize;
        let mut vars_found = false;
        while p < end {
            if src[p] == b'$' && p + 1 != end {
                p = self.check_variable(src, p + 1, &mut out_len, &mut vars_found);
            } else {
                p += 1;
                out_len += 1;
            }
        }
        if !vars_found {
            return None;
        }
        // The expanded string holds exactly the bytes written by this pass,
        // at most `out_len`.
        let mut d = Vec::with_capacity(out_len);
        p = 0;
        while p < end && d.len() < out_len {
            if src[p] == b'$' && p + 1 != end {
                let space = out_len - d.len();
                p = self.expand_single_variable(src, p, &mut d, space);
            } else {
                d.push(src[p]);
                p += 1;
            }
        }
        Some(d)
    }

    /// `ucl_copy_or_store_ptr`.
    fn copy_or_store(
        &self,
        src: &[u8],
        need_unescape: bool,
        need_lowercase: bool,
        need_expand: bool,
        unescape_squote: bool,
    ) -> Vec<u8> {
        let mut v = if need_lowercase {
            src.to_ascii_lowercase()
        } else {
            src.to_vec()
        };
        if need_unescape {
            v = if unescape_squote {
                unescape_squoted(&v)
            } else {
                unescape_json(&v)
            };
        }
        if need_expand {
            if let Some(expanded) = self.expand_variable(&v) {
                v = expanded;
            }
        }
        v
    }

    // ----- containers -----

    /// `ucl_parser_add_container`.
    fn add_container(
        &mut self,
        obj: Option<usize>,
        is_array: bool,
        level: u32,
        has_obrace: bool,
    ) -> Option<usize> {
        let nobj = match obj {
            None => self.new_node(if is_array {
                Val::Arr(Vec::new())
            } else {
                Val::Obj(ObjVal::default())
            }),
            Some(id) => {
                match (&self.nodes[id].val, is_array) {
                    (Val::Obj(_), true) | (Val::Arr(_), false) => {
                        self.set_err(UclErrorCode::Merge, "cannot merge an object with an array");
                        return None;
                    }
                    (Val::Obj(_), false) | (Val::Arr(_), true) => {}
                    _ => {
                        self.nodes[id].val = if is_array {
                            Val::Arr(Vec::new())
                        } else {
                            Val::Obj(ObjVal::default())
                        };
                    }
                }
                id
            }
        };
        self.state = if is_array { State::Value } else { State::Key };
        if level >= u16::MAX as u32 {
            self.set_err(
                UclErrorCode::Nested,
                "objects are nesting too deep (over 65535 limit)",
            );
            return None;
        }
        if self.stack.len() >= MAX_DEPTH {
            self.set_err(
                UclErrorCode::Nested,
                "objects are nesting too deep (over 1024 levels, a limit of this port)",
            );
            return None;
        }
        self.stack.push(Frame {
            node: nobj,
            level,
            line: self.line,
            flags: if has_obrace { STACK_HAS_OBRACE } else { 0 },
        });
        self.cur = Some(nobj);
        Some(nobj)
    }

    /// `ucl_parser_get_container`.
    fn get_container(&mut self) -> Option<usize> {
        let top = self.stack.last()?.node;
        if matches!(self.nodes[top].val, Val::Arr(_)) {
            let id = self.new_node(Val::Null);
            if let Val::Arr(items) = &mut self.nodes[top].val {
                items.push(id);
            }
            self.cur = Some(id);
            Some(id)
        } else {
            self.cur
        }
    }

    /// `ucl_parser_process_object_element` with `UCL_DUPLICATE_APPEND` and
    /// equal priorities: a repeated key joins the implicit array.
    fn process_object_element(&mut self, nobj: usize) -> bool {
        let Some(top) = self.stack.last().map(|st| st.node) else {
            return false;
        };
        let lookup = if self.lowercase_keys {
            self.nodes[nobj].key.to_ascii_lowercase()
        } else {
            self.nodes[nobj].key.clone()
        };
        if let Val::Obj(obj) = &mut self.nodes[top].val {
            match obj.index.get(&lookup) {
                Some(&slot) => obj.entries[slot].push(nobj),
                None => {
                    obj.index.insert(lookup, obj.entries.len());
                    obj.entries.push(vec![nobj]);
                }
            }
        }
        self.cur = Some(nobj);
        true
    }

    // ----- lexers -----

    /// `ucl_skip_comments`.
    fn skip_comments(&mut self) -> bool {
        let end = self.end();
        let mut p = self.pos;
        let mut nested = 0i32;
        let mut quoted = false;
        loop {
            if self.remain() > 0 && self.input[p] == b'#' {
                let mut restart = false;
                while p < end {
                    if self.input[p] == b'\n' {
                        self.skipc(&mut p);
                        restart = true;
                        break;
                    }
                    self.skipc(&mut p);
                }
                if restart {
                    continue;
                }
            } else if self.remain() >= 2 && self.input[p] == b'/' && self.input[p + 1] == b'*' {
                nested += 1;
                self.skipc(&mut p);
                self.skipc(&mut p);
                let mut restart = false;
                while p < end {
                    let ch = self.input[p];
                    if ch == b'"' && self.input[p - 1] != b'\\' {
                        quoted = !quoted;
                        self.skipc(&mut p);
                    } else if quoted {
                        self.skipc(&mut p);
                    } else if self.remain() >= 2 && ch == b'*' && self.input[p + 1] == b'/' {
                        self.skipc(&mut p);
                        self.skipc(&mut p);
                        nested -= 1;
                        if nested == 0 {
                            restart = true;
                            break;
                        }
                    } else if self.remain() >= 2 && ch == b'/' && self.input[p + 1] == b'*' {
                        nested += 1;
                        self.skipc(&mut p);
                        self.skipc(&mut p);
                    } else {
                        self.skipc(&mut p);
                    }
                }
                if restart {
                    continue;
                }
                if nested != 0 {
                    self.set_err(UclErrorCode::Nested, "unfinished multiline comment");
                    return false;
                }
            }
            return true;
        }
    }

    /// `ucl_lex_json_string`; the opening quote is already consumed.
    fn lex_json_string(
        &mut self,
        need_unescape: &mut bool,
        ucl_escape: &mut bool,
        var_expand: &mut bool,
    ) -> bool {
        let end = self.end();
        let mut p = self.pos;
        while p < end {
            let c = self.input[p];
            if c < 0x1f {
                if c == b'\n' {
                    self.set_err(UclErrorCode::Syntax, "unexpected newline");
                } else {
                    self.set_err(UclErrorCode::Syntax, "unexpected control character");
                }
                return false;
            } else if c == b'\\' {
                self.skipc(&mut p);
                if p >= end {
                    self.set_err(UclErrorCode::Syntax, "unfinished escape character");
                    return false;
                }
                let c = self.input[p];
                if test(c, flag::ESCAPE) {
                    if c == b'u' {
                        self.skipc(&mut p);
                        let mut i = 0;
                        while i < 4 && p < end {
                            if !self.input[p].is_ascii_hexdigit() {
                                self.set_err(UclErrorCode::Syntax, "invalid utf escape");
                                return false;
                            }
                            self.skipc(&mut p);
                            i += 1;
                        }
                        if p >= end {
                            self.set_err(UclErrorCode::Syntax, "unfinished escape character");
                            return false;
                        }
                    } else {
                        self.skipc(&mut p);
                    }
                }
                *need_unescape = true;
                *ucl_escape = true;
                continue;
            } else if c == b'"' {
                self.skipc(&mut p);
                return true;
            } else if test(c, flag::UCL_UNSAFE) {
                *ucl_escape = true;
            } else if c == b'$' {
                *var_expand = true;
            }
            self.skipc(&mut p);
        }
        self.set_err(UclErrorCode::Syntax, "no quote at the end of json string");
        false
    }

    /// `ucl_lex_squoted_string`; the opening quote is already consumed.
    fn lex_squoted_string(&mut self, need_unescape: &mut bool) -> bool {
        let end = self.end();
        let mut p = self.pos;
        while p < end {
            let c = self.input[p];
            if c == b'\\' {
                self.skipc(&mut p);
                if p >= end {
                    self.set_err(UclErrorCode::Syntax, "unfinished escape character");
                    return false;
                }
                self.skipc(&mut p);
                *need_unescape = true;
                continue;
            } else if c == b'\'' {
                self.skipc(&mut p);
                return true;
            }
            self.skipc(&mut p);
        }
        self.set_err(
            UclErrorCode::Syntax,
            "no quote at the end of single quoted string",
        );
        false
    }

    /// `ucl_parse_string_value`.
    fn parse_string_value(&mut self, var_expand: &mut bool, need_unescape: &mut bool) {
        let end = self.end();
        let mut p = self.pos;
        let (mut figure_open, mut figure_close) = (0i32, 0i32);
        let (mut square_open, mut square_close) = (0i32, 0i32);
        while p < end {
            let ch = self.input[p];
            if ch == b'{' {
                figure_open += 1;
            } else if ch == b'}' {
                figure_close += 1;
                if figure_close <= figure_open {
                    self.skipc(&mut p);
                    continue;
                }
            } else if ch == b'[' {
                square_open += 1;
            } else if ch == b']' {
                square_close += 1;
                if square_close <= square_open {
                    self.skipc(&mut p);
                    continue;
                }
            } else if ch == b'$' {
                *var_expand = true;
            } else if ch == b'\\' {
                *need_unescape = true;
                self.skipc(&mut p);
                if p < end {
                    self.skipc(&mut p);
                }
                continue;
            }
            if is_atom_end(ch) || (self.remain() >= 2 && is_comment(ch, self.input[p + 1])) {
                break;
            }
            self.skipc(&mut p);
        }
    }

    /// `ucl_parse_multiline_string`: returns (len, begin); len 0 is an error.
    fn parse_multiline_string(
        &mut self,
        term: usize,
        term_len: usize,
        var_expand: &mut bool,
    ) -> (usize, usize) {
        let end = self.end();
        let mut p = self.pos;
        let c = p;
        let mut newline = false;
        let mut len = 0;
        while p < end {
            if newline {
                if end - p < term_len {
                    return (0, c);
                } else if self.input[p..p + term_len] == self.input[term..term + term_len] {
                    let tend = p + term_len;
                    if tend < end && !matches!(self.input[tend], b'\n' | b';' | b',') {
                        // Incomplete terminator
                        self.skipc(&mut p);
                        continue;
                    }
                    len = p - c;
                    self.pos = p + term_len;
                    self.column = term_len as u32;
                    break;
                }
            }
            if self.input[p] == b'\n' {
                newline = true;
            } else {
                if self.input[p] == b'$' {
                    *var_expand = true;
                }
                newline = false;
            }
            self.skipc(&mut p);
        }
        (len, c)
    }

    /// `ucl_lex_number`.
    fn lex_number(&mut self, obj: usize) -> bool {
        match maybe_parse_number(&self.input, self.pos, self.end()) {
            Ok((val, newpos)) => {
                self.nodes[obj].val = val;
                self.column += (newpos - self.pos) as u32;
                self.pos = newpos;
                true
            }
            Err(NumErr::Range) => {
                self.set_err(UclErrorCode::Syntax, "numeric value out of range");
                false
            }
            Err(NumErr::Inval) => false,
        }
    }

    // ----- grammar -----

    /// `ucl_parse_key`.
    fn parse_key(&mut self, got_content: &mut bool) -> bool {
        let end = self.end();
        let mut p = self.pos;
        let mut c: Option<usize> = None;
        let mut key_end = p;
        let mut got_quote = false;
        let (mut got_eq, mut got_semicolon) = (false, false);
        let (mut need_unescape, mut ucl_escape, mut var_expand) = (false, false, false);

        if self.at(p) == b'.' && !self.disable_macro {
            self.skipc(&mut p);
            self.prev_state = self.state;
            self.state = State::MacroName;
            self.end_of_object = false;
            return true;
        }
        while p < end {
            let ch = self.input[p];
            if c.is_none() {
                if self.remain() >= 2 && is_comment(ch, self.input[p + 1]) {
                    if !self.skip_comments() {
                        return false;
                    }
                    p = self.pos;
                } else if test(ch, flag::WHITESPACE_UNSAFE) {
                    self.skipc(&mut p);
                } else if test(ch, flag::KEY_START) {
                    c = Some(p);
                    self.skipc(&mut p);
                    *got_content = true;
                } else if ch == b'"' {
                    c = Some(p + 1);
                    got_quote = true;
                    *got_content = true;
                    self.skipc(&mut p);
                } else if ch == b'}' {
                    self.end_of_object = true;
                    return true;
                } else if ch == b'.' && !self.disable_macro {
                    self.skipc(&mut p);
                    self.prev_state = self.state;
                    self.state = State::MacroName;
                    return true;
                } else {
                    self.set_err(UclErrorCode::Syntax, "key must begin with a letter");
                    return false;
                }
            } else if !got_quote {
                if test(ch, flag::KEY) {
                    *got_content = true;
                    self.skipc(&mut p);
                } else if test(ch, flag::KEY_SEP) {
                    key_end = p;
                    break;
                } else {
                    self.set_err(UclErrorCode::Syntax, "invalid character in a key");
                    return false;
                }
            } else {
                if !self.lex_json_string(&mut need_unescape, &mut ucl_escape, &mut var_expand) {
                    return false;
                }
                key_end = self.pos - 1;
                p = self.pos;
                break;
            }
        }

        if p >= end && *got_content {
            self.set_err(UclErrorCode::Syntax, "unfinished key");
            return false;
        } else if !*got_content {
            return true;
        }
        self.end_of_object = false;
        while p < end {
            let ch = self.input[p];
            if test(ch, flag::WHITESPACE) {
                self.skipc(&mut p);
            } else if ch == b'=' {
                if !got_eq && !got_semicolon {
                    self.skipc(&mut p);
                    got_eq = true;
                } else {
                    self.set_err(UclErrorCode::Syntax, "unexpected '=' character");
                    return false;
                }
            } else if ch == b':' {
                if !got_eq && !got_semicolon {
                    self.skipc(&mut p);
                    got_semicolon = true;
                } else {
                    self.set_err(UclErrorCode::Syntax, "unexpected ':' character");
                    return false;
                }
            } else if self.remain() >= 2 && is_comment(ch, self.input[p + 1]) {
                if !self.skip_comments() {
                    return false;
                }
                p = self.pos;
            } else {
                break;
            }
        }
        if p >= end {
            self.set_err(UclErrorCode::Syntax, "unfinished key");
            return false;
        }

        if !(got_semicolon || got_eq) {
            // key1 ... keyN {} or [] is a nested object hierarchy.
            let mut t = p;
            self.next_key = false;
            while test(self.at(t), flag::WHITESPACE) {
                t += 1;
            }
            if self.at(t) != b'{' && self.at(t) != b'[' {
                while t < end {
                    let ch = self.input[t];
                    if matches!(ch, b',' | b';' | b'\n' | b'\r') {
                        break;
                    } else if ch == b'{' || ch == b'[' {
                        self.next_key = true;
                        break;
                    }
                    t += 1;
                }
            }
        }

        let start = c.expect("key start is set when content was read");
        let key = self.copy_or_store(
            &self.input[start..key_end],
            need_unescape,
            self.lowercase_keys,
            false,
            false,
        );
        if key.is_empty() {
            self.set_err(UclErrorCode::Syntax, "empty keys are not allowed");
            return false;
        }
        let nobj = self.new_node(Val::Null);
        self.nodes[nobj].key = key;
        if !self.process_object_element(nobj) {
            return false;
        }
        if ucl_escape {
            self.nodes[nobj].escape_key = true;
        }
        true
    }

    /// `ucl_parse_value`.
    fn parse_value(&mut self) -> bool {
        let end = self.end();
        let mut p = self.pos;
        let mut obj: Option<usize> = None;
        let (mut need_unescape, mut ucl_escape, mut var_expand) = (false, false, false);

        if test(self.at(p), flag::WHITESPACE_UNSAFE)
            || (self.remain() >= 2 && is_comment(self.at(p), self.at(p + 1)))
        {
            while p < end && test(self.input[p], flag::WHITESPACE_UNSAFE) {
                self.skipc(&mut p);
            }
            if !self.skip_comments() {
                return false;
            }
            p = self.pos;
        }

        if p >= end {
            return true;
        }
        let c = p;
        match self.input[p] {
            b'"' => {
                self.skipc(&mut p);
                if !self.lex_json_string(&mut need_unescape, &mut ucl_escape, &mut var_expand) {
                    return false;
                }
                let Some(obj) = self.get_container() else {
                    return false;
                };
                let s = self.copy_or_store(
                    &self.input[c + 1..self.pos - 1],
                    need_unescape,
                    false,
                    var_expand,
                    false,
                );
                self.nodes[obj].val = Val::Str(s, StrKind::Plain);
                self.state = State::AfterValue;
                return true;
            }
            b'\'' => {
                self.skipc(&mut p);
                if !self.lex_squoted_string(&mut need_unescape) {
                    return false;
                }
                let Some(obj) = self.get_container() else {
                    return false;
                };
                let s = self.copy_or_store(
                    &self.input[c + 1..self.pos - 1],
                    need_unescape,
                    false,
                    var_expand,
                    true,
                );
                self.nodes[obj].val = Val::Str(s, StrKind::Squoted);
                self.state = State::AfterValue;
                return true;
            }
            open @ (b'{' | b'[') => {
                let is_array = open == b'[';
                let Some(target) = self.get_container() else {
                    self.state = State::Error;
                    self.set_err(
                        UclErrorCode::Syntax,
                        if is_array {
                            "array value must be a part of an object"
                        } else {
                            "object value must be a part of an object"
                        },
                    );
                    return false;
                };
                let Some(level) = self.stack.last().map(|st| st.level) else {
                    return false;
                };
                if self
                    .add_container(Some(target), is_array, level, true)
                    .is_none()
                {
                    return false;
                }
                self.skipc(&mut p);
                return true;
            }
            b']' if self.top_is_array() => {
                self.state = State::AfterValue;
                return true;
            }
            b'<' => {
                obj = self.get_container();
                let Some(target) = obj else {
                    self.state = State::Error;
                    self.set_err(
                        UclErrorCode::Syntax,
                        "multiline value must be a part of an object",
                    );
                    return false;
                };
                if end - p > 3 && &self.input[p..p + 2] == b"<<" {
                    p += 2;
                    while p < end && self.input[p].is_ascii_uppercase() {
                        p += 1;
                    }
                    if p == end {
                        self.set_err(UclErrorCode::Syntax, "unterminated multiline value");
                        return false;
                    }
                    if self.input[p] == b'\n' {
                        self.pos = p + 1;
                        self.column = 0;
                        self.line += 1;
                        let term = c + 2;
                        let (len, beg) =
                            self.parse_multiline_string(term, p - term, &mut var_expand);
                        if len == 0 {
                            self.set_err(UclErrorCode::Syntax, "unterminated multiline value");
                            return false;
                        }
                        let s = self.copy_or_store(
                            &self.input[beg..beg + len - 1],
                            false,
                            false,
                            var_expand,
                            false,
                        );
                        self.nodes[target].val = Val::Str(s, StrKind::Multiline);
                        self.state = State::AfterValue;
                        return true;
                    }
                }
                // Fall back to ordinary strings.
            }
            _ => {}
        }

        // parse_string:
        if obj.is_none() {
            obj = self.get_container();
        }
        let Some(obj) = obj else {
            self.state = State::Error;
            self.set_err(UclErrorCode::Syntax, "value must be a part of an object");
            return false;
        };
        if test(self.input[p], flag::VALUE_DIGIT_START) {
            if self.lex_number(obj) {
                self.state = State::AfterValue;
                return true;
            }
            if self.state == State::Error {
                return false;
            }
        }
        self.parse_string_value(&mut var_expand, &mut need_unescape);
        let mut stripped = 0usize;
        while self.pos > stripped && test(self.input[self.pos - 1 - stripped], flag::WHITESPACE) {
            stripped += 1;
        }
        let str_len = self.pos as isize - c as isize - stripped as isize;
        if str_len <= 0 {
            self.set_err(UclErrorCode::Syntax, "string value must not be empty");
            return false;
        }
        let s = &self.input[c..c + str_len as usize];
        let val = if s == b"null" {
            Val::Null
        } else if s == b"nan" {
            Val::Float(f64::NAN)
        } else if s == b"inf" {
            Val::Float(f64::INFINITY)
        } else if let Some(b) = maybe_parse_boolean(s) {
            Val::Bool(b)
        } else {
            Val::Str(
                self.copy_or_store(s, need_unescape, false, var_expand, false),
                StrKind::Plain,
            )
        };
        self.nodes[obj].val = val;
        self.state = State::AfterValue;
        true
    }

    /// `ucl_parse_after_value`.
    fn parse_after_value(&mut self) -> bool {
        let end = self.end();
        let mut p = self.pos;
        let mut got_sep = false;
        while p < end {
            let ch = self.input[p];
            if test(ch, flag::WHITESPACE) {
                self.skipc(&mut p);
            } else if self.remain() >= 2 && is_comment(ch, self.input[p + 1]) {
                if !self.skip_comments() {
                    return false;
                }
                got_sep = true;
                p = self.pos;
            } else if is_atom_end(ch) {
                if ch == b'}' || ch == b']' {
                    if self.stack.is_empty() {
                        self.set_err(
                            UclErrorCode::Syntax,
                            "end of array or object detected without corresponding start",
                        );
                        return false;
                    }
                    if (ch == b'}' && self.top_is_object()) || (ch == b']' && self.top_is_array()) {
                        let (flags, open_line) = {
                            let st = self.stack.last().expect("stack is not empty");
                            (st.flags, st.line)
                        };
                        if flags & STACK_HAS_OBRACE == 0 {
                            self.err_code = UclErrorCode::Unpaired;
                            self.create_err(format!(
                                "memory:{} object closed with }} is not opened with {{ at line {}",
                                self.line, open_line
                            ));
                            return false;
                        }
                        if flags & STACK_AUTOMATIC != 0 {
                            if let Some(st) = self.stack.last_mut() {
                                st.flags = 0;
                            }
                        } else {
                            self.stack.pop();
                        }
                        while self.stack.len() > 1 {
                            let n = self.stack.len();
                            if self.stack[n - 2].level == self.stack[n - 1].level {
                                break;
                            }
                            self.cur = Some(self.stack[n - 1].node);
                            self.stack.pop();
                        }
                    } else {
                        self.set_err(
                            UclErrorCode::Syntax,
                            "unexpected terminating symbol detected",
                        );
                        return false;
                    }
                    if self.stack.is_empty() {
                        // Ignore everything after a top object.
                        return true;
                    }
                    self.skipc(&mut p);
                    got_sep = true;
                } else {
                    got_sep = true;
                    self.skipc(&mut p);
                }
            } else {
                if !got_sep {
                    self.set_err(UclErrorCode::Syntax, "delimiter is missing");
                    return false;
                }
                return true;
            }
        }
        true
    }

    /// `ucl_state_machine`.
    fn state_machine(&mut self) -> bool {
        let end = self.end();
        if self.top.is_none() {
            self.state = State::Init;
        }
        let mut p = self.pos;
        let mut macro_start = 0usize;
        while self.pos < end {
            match self.state {
                State::Init => {
                    if !self.skip_comments() {
                        self.prev_state = self.state;
                        self.state = State::Error;
                        return false;
                    }
                    let mut seen_obrace = false;
                    // `p` is C's stale local here; skipc moves the chunk.
                    while p < end && test(self.input[p], flag::WHITESPACE_UNSAFE) {
                        self.skipc(&mut p);
                    }
                    p = self.pos;
                    if p < end {
                        if self.input[p] == b'[' {
                            self.state = State::Value;
                            self.skipc(&mut p);
                            seen_obrace = true;
                        } else if self.input[p] == b'{' {
                            self.skipc(&mut p);
                            self.state = State::KeyObrace;
                            seen_obrace = true;
                        } else {
                            self.state = State::Key;
                        }
                    }
                    if self.top.is_none() {
                        let is_array = self.state == State::Value;
                        let Some(obj) = self.add_container(None, is_array, 0, seen_obrace) else {
                            return false;
                        };
                        self.top = Some(obj);
                        self.cur = Some(obj);
                    }
                }
                State::Key | State::KeyObrace => {
                    if self.state == State::KeyObrace {
                        if let Some(st) = self.stack.last_mut() {
                            st.flags |= STACK_HAS_OBRACE | STACK_AUTOMATIC;
                        }
                    }
                    while p < end && test(self.input[p], flag::WHITESPACE_UNSAFE) {
                        self.skipc(&mut p);
                    }
                    if p == end || self.input[p] == b'}' {
                        self.state = State::AfterValue;
                        continue;
                    }
                    if self.stack.is_empty() {
                        self.set_err(
                            UclErrorCode::Syntax,
                            "top object is finished but the parser expects a key",
                        );
                        self.prev_state = self.state;
                        self.state = State::Error;
                        return false;
                    }
                    let mut got_content = false;
                    if !self.parse_key(&mut got_content) {
                        self.prev_state = self.state;
                        self.state = State::Error;
                        return false;
                    }
                    if self.end_of_object {
                        p = self.pos;
                        self.state = State::AfterValue;
                        continue;
                    } else if self.state != State::MacroName {
                        if self.next_key && self.top_is_object() {
                            let level = self.stack.last().map_or(0, |st| st.level) + 1;
                            let has_obrace = self.state == State::KeyObrace;
                            if self
                                .add_container(self.cur, false, level, has_obrace)
                                .is_none()
                            {
                                return false;
                            }
                        } else if got_content {
                            self.state = State::Value;
                        }
                    } else {
                        macro_start = self.pos;
                    }
                    p = self.pos;
                }
                State::Value => {
                    if self.cur.is_none() || !self.parse_value() {
                        self.prev_state = self.state;
                        self.state = State::Error;
                        return false;
                    }
                    p = self.pos;
                }
                State::AfterValue => {
                    if !self.parse_after_value() {
                        self.prev_state = self.state;
                        self.state = State::Error;
                        return false;
                    }
                    if self.stack.is_empty() {
                        // Skip everything at the end.
                        return true;
                    }
                    self.state = if self.top_is_object() {
                        State::Key
                    } else {
                        State::Value
                    };
                    p = self.pos;
                }
                State::MacroName => {
                    // Only reachable with macros enabled; macro handlers are
                    // out of scope for this port.
                    if !test(self.input[p], flag::WHITESPACE_UNSAFE) && self.input[p] != b'(' {
                        self.skipc(&mut p);
                    } else {
                        let name = self.input[macro_start..p].to_vec();
                        let shown = String::from_utf8_lossy(&name).into_owned();
                        if name.is_empty() {
                            self.create_err(format!(
                                "error at memory:{} at column {}: invalid macro name",
                                self.line, self.column
                            ));
                        } else if KNOWN_MACROS.contains(&name.as_slice()) {
                            self.err_code = UclErrorCode::Macro;
                            self.create_err(format!(
                                "error at memory:{} at column {}: macro '{shown}' is not supported by this port",
                                self.line, self.column
                            ));
                        } else {
                            let ch = self.at(self.pos) as char;
                            self.create_err(format!(
                                "error at memory:{} at column {}: unknown macro: '{shown}', character: '{ch}'",
                                self.line, self.column
                            ));
                        }
                        self.state = State::Error;
                        return false;
                    }
                }
                State::Error => return false,
            }
        }

        if !self.stack.is_empty() && self.state != State::Error {
            let mut has_error = false;
            for i in (0..self.stack.len()).rev() {
                if self.stack[i].flags & STACK_HAS_OBRACE != 0 {
                    let msg = format!(
                        "memory:{} unmatched open brace at {}; ",
                        self.line, self.stack[i].line
                    );
                    self.err.get_or_insert_with(String::new).push_str(&msg);
                    has_error = true;
                }
            }
            if has_error {
                self.err_code = UclErrorCode::Unpaired;
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_object() {
        let mut p = Parser::new(true, true);
        let obj = p.parse(b"{ \"key1\": value; }").unwrap();
        match &obj {
            Object::Map(m) => {
                assert_eq!(m.get("key1"), Some(&Object::String("value".into())));
            }
            _ => panic!("expected a map"),
        }
    }

    #[test]
    fn no_panic_on_empty() {
        let mut p = Parser::new(true, true);
        let obj = p.parse(b"").unwrap();
        assert!(matches!(obj, Object::Map(_)));
    }

    #[test]
    fn variable_expansion() {
        let mut p = Parser::new(false, true);
        p.register_variable("ABI", "unknown");
        let obj = p.parse(b"key = \"$ABItest\";").unwrap();
        match &obj {
            Object::Map(m) => match m.get("key") {
                Some(Object::String(s)) => assert_eq!(s, b"unknowntest"),
                _ => panic!("expected string"),
            },
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn unescape_helpers_match_c() {
        assert_eq!(unescape_json(b"a\\u0041\\n"), b"aA\n");
        assert_eq!(unescape_json(b"\\"), b"\\");
        assert_eq!(unescape_squoted(b"\\'x\\n"), b"'x\\n");
    }
}
