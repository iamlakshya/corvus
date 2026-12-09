#![forbid(unsafe_code)]

//! Pure domain models, prefixed UUIDv7 identifiers, configurable permission
//! bitmasks, outbound guardrails, and canonical RFC 9457 error specifications
//! for Corvus.
//!
//! This crate intentionally has **zero** I/O, networking, or database driver
//! dependencies.

pub mod calendar;
pub mod contacts;
pub mod errors;
pub mod files;
pub mod guardrails;
pub mod ids;
pub mod mail;
pub mod permissions;
pub mod rules;
pub mod search_ast;
pub mod signals;

pub use calendar::*;
pub use contacts::*;
pub use errors::*;
pub use files::*;
pub use guardrails::*;
pub use ids::*;
pub use mail::*;
pub use permissions::*;
pub use rules::*;
pub use search_ast::*;
pub use signals::*;
