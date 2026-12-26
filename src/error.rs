//! Typed errors mirroring the C `ucl_error_t` codes together with the error
//! message, line and column exactly as `ucl_parser_get_error` /
//! `ucl_parser_get_linenum` / `ucl_parser_get_column` report them.

use std::fmt;

/// C error codes returned by the parser, mirroring `enum ucl_error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i32)]
pub enum UclErrorCode {
    /// No error.
    Ok = 0,
    /// Syntax error occurred during parsing.
    Syntax,
    /// IO error occurred during parsing.
    Io,
    /// Invalid state machine state.
    State,
    /// Input has too many recursion levels.
    Nested,
    /// Input has too many recursion levels (unpaired).
    Unpaired,
    /// Error processing a macro.
    Macro,
    /// Internal unclassified error.
    Internal,
    /// SSL error.
    Ssl,
    /// A merge error occurred.
    Merge,
}

impl UclErrorCode {
    pub fn from_c(code: i32) -> Self {
        match code {
            0 => UclErrorCode::Ok,
            1 => UclErrorCode::Syntax,
            2 => UclErrorCode::Io,
            3 => UclErrorCode::State,
            4 => UclErrorCode::Nested,
            5 => UclErrorCode::Unpaired,
            6 => UclErrorCode::Macro,
            7 => UclErrorCode::Internal,
            8 => UclErrorCode::Ssl,
            9 => UclErrorCode::Merge,
            _ => UclErrorCode::Internal,
        }
    }

    pub fn as_c(self) -> i32 {
        self as i32
    }
}

impl fmt::Display for UclErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UclErrorCode::Ok => write!(f, "ok"),
            UclErrorCode::Syntax => write!(f, "syntax"),
            UclErrorCode::Io => write!(f, "io"),
            UclErrorCode::State => write!(f, "state"),
            UclErrorCode::Nested => write!(f, "nested"),
            UclErrorCode::Unpaired => write!(f, "unpaired"),
            UclErrorCode::Macro => write!(f, "macro"),
            UclErrorCode::Internal => write!(f, "internal"),
            UclErrorCode::Ssl => write!(f, "ssl"),
            UclErrorCode::Merge => write!(f, "merge"),
        }
    }
}

/// A typed parser error carrying the C error code, the message text and the
/// line/column where the error was detected.
#[derive(Debug, Clone)]
pub struct UclError {
    pub code: UclErrorCode,
    pub message: String,
    pub line: u32,
    pub column: u32,
}

impl UclError {
    pub fn new(code: UclErrorCode, message: impl Into<String>, line: u32, column: u32) -> Self {
        Self {
            code,
            message: message.into(),
            line,
            column,
        }
    }

    pub fn syntax(message: impl Into<String>, line: u32, column: u32) -> Self {
        Self::new(UclErrorCode::Syntax, message, line, column)
    }

    pub fn nested(message: impl Into<String>, line: u32, column: u32) -> Self {
        Self::new(UclErrorCode::Nested, message, line, column)
    }

    pub fn is_ok(&self) -> bool {
        self.code == UclErrorCode::Ok
    }
}

impl fmt::Display for UclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ucl error {} at line {} column {}: {}",
            self.code, self.line, self.column, self.message
        )
    }
}

impl std::error::Error for UclError {}

/// Result type returned by the parser.
pub type UclResult<T> = Result<T, UclError>;
