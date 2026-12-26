//! Character classification for the UCL/JSON lexer.
//!
//! These functions mirror the semantics of upstream's `ucl_chartable[256]`
//! bitflag table. The parser uses them to decide what can start a key, what is
//! whitespace, what ends a value, and which characters are special in strings.

/// Whitespace: space, tab, LF, CR, FF, VT.
pub fn is_whitespace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\x0b')
}

/// Whitespace that also separates/terminates a value in UCL mode.
pub fn is_whitespace_unsafe(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\x0b')
}

/// A character that can start an unquoted key.
pub fn is_key_start(c: u8) -> bool {
    matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'/' | b'-' | b'.' | b'0'..=b'9' | b'_') || c >= 0x80
}

/// A character that can appear inside an unquoted key.
pub fn is_key_char(c: u8) -> bool {
    is_key_start(c)
        || matches!(
            c,
            b'%' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b'<' | b'>' | b'?' | b'@'
        )
        || c >= 0x80
}

/// A digit.
pub fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// A hex digit.
pub fn is_hex_digit(c: u8) -> bool {
    c.is_ascii_hexdigit()
}

/// A character that can start a value.
pub fn is_value_digit_start(c: u8) -> bool {
    matches!(c, b'-' | b'.' | b'0'..=b'9' | b'+')
}

/// A character that can appear in a value string.
pub fn is_value_str(c: u8) -> bool {
    // Most printable characters are value-str characters.
    !is_whitespace(c)
        && !matches!(
            c,
            b'"' | b'#' | b';' | b',' | b'{' | b'}' | b'[' | b']' | b':' | b'='
        )
}

/// A value-terminating character in UCL mode.
pub fn is_value_end(c: u8) -> bool {
    matches!(c, b';' | b',' | b'\n' | b'\r' | b'\x0b' | b'\x0c' | b'\0')
}

/// A key-separating character.
pub fn is_key_sep(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b':' | b'=')
}

/// Characters that must be escaped in a JSON string.
pub fn is_json_unsafe(c: u8) -> bool {
    matches!(
        c,
        b'\n' | b'\r' | b'\t' | b'\x08' | b'\x0c' | b'\x0b' | b'\\' | b'"' | b'\0'
    )
}

/// Characters not allowed at all.
pub fn is_denied(c: u8) -> bool {
    // Control characters below 0x20 other than the common whitespace ones.
    c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c')
}

/// Characters that terminate an unquoted value.
pub fn is_ucl_unsafe(c: u8) -> bool {
    matches!(c, b';' | b',' | b'\n' | b'\r' | b'\0' | b'\t' | b' ' | b'{')
}

/// Bit flags of upstream's `ucl_chartable` (`enum ucl_character_type`).
pub mod flag {
    pub const DENIED: u16 = 1 << 0;
    pub const KEY: u16 = 1 << 1;
    pub const KEY_START: u16 = 1 << 2;
    pub const WHITESPACE: u16 = 1 << 3;
    pub const WHITESPACE_UNSAFE: u16 = 1 << 4;
    pub const VALUE_END: u16 = 1 << 5;
    pub const VALUE_STR: u16 = 1 << 6;
    pub const VALUE_DIGIT: u16 = 1 << 7;
    pub const VALUE_DIGIT_START: u16 = 1 << 8;
    pub const ESCAPE: u16 = 1 << 9;
    pub const KEY_SEP: u16 = 1 << 10;
    pub const JSON_UNSAFE: u16 = 1 << 11;
    pub const UCL_UNSAFE: u16 = 1 << 12;
}

/// Upstream's `ucl_chartable[256]`, generated mechanically from
/// `upstream/src/ucl_chartable.h`.
pub const TABLE: [u16; 256] = [
    0x1820, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x1800, 0x1c18, 0x1830, 0x0010,
    0x1810, 0x1830, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001,
    0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x0001, 0x1458, 0x0040, 0x1a40, 0x0020,
    0x0040, 0x0040, 0x0040, 0x0040, 0x0040, 0x0040, 0x0040, 0x10c0, 0x0020, 0x01c2, 0x00c2, 0x0246,
    0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x01c6, 0x1440, 0x0020,
    0x0040, 0x1440, 0x0040, 0x0040, 0x0040, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6,
    0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6,
    0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x1040, 0x1a40, 0x0020, 0x0040, 0x0046,
    0x0040, 0x00c6, 0x02c6, 0x00c6, 0x00c6, 0x00c6, 0x02c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6, 0x00c6,
    0x00c6, 0x00c6, 0x02c6, 0x00c6, 0x00c6, 0x00c6, 0x02c6, 0x00c6, 0x02c6, 0x02c6, 0x00c6, 0x00c6,
    0x00c6, 0x00c6, 0x00c6, 0x1040, 0x0040, 0x0020, 0x0040, 0x0001, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046, 0x0046,
    0x0046, 0x0046, 0x0046, 0x0046,
];

/// C's `ucl_test_character`: true if `c` has any of `flags`.
pub fn test(c: u8, flags: u16) -> bool {
    TABLE[c as usize] & flags != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_smoke() {
        assert!(is_whitespace(b' '));
        assert!(is_whitespace(b'\n'));
        assert!(!is_whitespace(b'a'));
        assert!(is_digit(b'5'));
        assert!(!is_digit(b'x'));
        assert!(is_hex_digit(b'a'));
        assert!(is_hex_digit(b'F'));
        assert!(is_key_start(b'a'));
        assert!(is_key_start(b'Z'));
        assert!(is_value_end(b';'));
        assert!(is_value_end(b','));
        assert!(is_json_unsafe(b'"'));
        assert!(is_json_unsafe(b'\\'));
        assert!(!is_json_unsafe(b'a'));
    }
}
