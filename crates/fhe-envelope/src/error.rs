use thiserror::Error;

/// Reasons an envelope is rejected. Every variant is a hard failure; nothing is repaired.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// Fewer bytes than the fixed header.
    #[error("envelope truncated: {len} bytes, header needs {needed}")]
    Truncated {
        /// Bytes supplied.
        len: usize,
        /// Bytes required.
        needed: usize,
    },
    /// The first four bytes are not the envelope magic.
    #[error("not an FHE envelope (bad magic)")]
    BadMagic,
    /// The format version is not understood by this build.
    #[error("unsupported envelope format version {0}")]
    UnsupportedVersion(u16),
    /// Unknown scheme identifier.
    #[error("unknown scheme id {0}")]
    UnknownScheme(u8),
    /// Unknown object kind.
    #[error("unknown object kind {0}")]
    UnknownKind(u8),
    /// The reserved byte is not zero.
    #[error("reserved header byte is {0}, expected 0")]
    ReservedNonZero(u8),
    /// Declared payload exceeds the caller's limit.
    #[error("payload of {declared} bytes exceeds limit of {limit} bytes")]
    PayloadTooLarge {
        /// Declared payload length.
        declared: u64,
        /// Caller-supplied limit.
        limit: u64,
    },
    /// Declared payload length differs from the bytes present (truncation or trailing data).
    #[error("declared payload length {declared} but {actual} bytes present")]
    LengthMismatch {
        /// Declared payload length.
        declared: u64,
        /// Bytes actually present after the header.
        actual: u64,
    },
}
