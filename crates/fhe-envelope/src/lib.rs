//! Scheme-agnostic, versioned binary framing for FHE objects.
//!
//! An envelope is a fixed 36-byte header followed by an opaque payload:
//!
//! | offset | size | field                                          |
//! |-------:|-----:|------------------------------------------------|
//! | 0      | 4    | magic `b"FHEv"`                                |
//! | 4      | 2    | format version, little endian (currently `1`)  |
//! | 6      | 1    | [`Scheme`]                                     |
//! | 7      | 1    | [`Kind`]                                       |
//! | 8      | 1    | value type (backend-defined, `0` for keys)     |
//! | 9      | 1    | reserved, must be `0`                          |
//! | 10     | 2    | profile id (backend-defined), little endian    |
//! | 12     | 16   | [`KeyId`]                                      |
//! | 28     | 8    | payload length, little endian                  |
//! | 36     | n    | payload                                        |
//!
//! This crate performs **no cryptography** and gives **no integrity or authenticity**
//! guarantee: anyone can construct or alter an envelope. It exists so that routers,
//! storage and messaging layers can identify and bound FHE objects without linking an
//! FHE backend, and so that backends reject mismatched objects with precise errors.

// Library code must report failures as errors; tests and benches may abort.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod error;
mod format;
mod header;

pub use error::EnvelopeError;
pub use format::{decode, encode, Envelope, FORMAT_VERSION, HEADER_LEN, MAGIC};
pub use header::{Header, KeyId, Kind, Scheme};
