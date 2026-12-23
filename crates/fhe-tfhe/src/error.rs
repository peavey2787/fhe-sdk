use crate::Profile;
use fhe_envelope::{EnvelopeError, KeyId, Kind, Scheme};
use thiserror::Error;

/// Every failure the SDK reports. Nothing is silently repaired or downgraded.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FheError {
    /// The envelope framing is malformed.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// The envelope belongs to another FHE scheme.
    #[error("expected a TFHE object, found scheme {0:?}")]
    UnexpectedScheme(Scheme),
    /// The envelope holds a different kind of object.
    #[error("expected {expected:?}, found {found:?}")]
    UnexpectedKind {
        /// Kind the caller asked for.
        expected: Kind,
        /// Kind in the envelope.
        found: Kind,
    },
    /// The ciphertext encrypts a different value type.
    #[error("expected value type {expected}, found {found}")]
    UnexpectedValueType {
        /// Type code the caller asked for.
        expected: u8,
        /// Type code in the envelope.
        found: u8,
    },
    /// The profile id is not known to this build.
    #[error("unknown profile id {0}")]
    UnknownProfile(u16),
    /// The object was made under a different parameter profile.
    #[error("profile mismatch: expected {expected}, found {found}")]
    ProfileMismatch {
        /// Profile of the key in use.
        expected: Profile,
        /// Profile of the object.
        found: Profile,
    },
    /// The object belongs to a different key set.
    #[error("key mismatch: expected key {expected}, found key {found}")]
    KeyMismatch {
        /// Key id of the key in use.
        expected: KeyId,
        /// Key id of the object.
        found: KeyId,
    },
    /// Secret key bytes decode to a key whose parameters do not match the declared profile.
    #[error("secret key parameters do not match profile {0}")]
    NonConformantKey(Profile),
    /// TFHE-rs refused to serialize the object (for example, it exceeds the size limit).
    #[error("serialization failed: {0}")]
    Serialization(String),
    /// TFHE-rs refused the payload: corrupt, oversized, wrong type or non-conformant parameters.
    #[error("deserialization failed: {0}")]
    Deserialization(String),
    /// The operating system could not supply randomness for a key id.
    #[error("randomness unavailable: {0}")]
    Randomness(String),
}
