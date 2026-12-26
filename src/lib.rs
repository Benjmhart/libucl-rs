//! Safe Rust port of libucl - the Universal Configuration Language parser.
//!
//! This crate is a safe, dependency-free reimplementation of the in-scope
//! parts of vstakhov/libucl release 0.9.4 (commit
//! `058286f4f85e2a66130e8bdaddf402d9c78d259c`): the UCL/JSON parser, the
//! object model, the CONFIG/JSON/JSON_COMPACT/YAML/MSGPACK emitters and the
//! MessagePack parser. Macros (`.include`/`.priority`/`.load`/`.inherit`),
//! schema validation, sexp and Lua/Python bindings are out of scope.

#![forbid(unsafe_code)]

pub mod chartable;
pub mod emitter;
pub mod error;
pub mod msgpack;
pub mod object;
pub mod parser;

/// Upstream release implemented by this port.
pub const UPSTREAM_VERSION: &str = "0.9.4";

/// Upstream commit this port was made against.
pub const UPSTREAM_COMMIT: &str = "058286f4f85e2a66130e8bdaddf402d9c78d259c";
