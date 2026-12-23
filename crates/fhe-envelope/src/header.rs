use crate::EnvelopeError;
use std::fmt;

/// FHE scheme family that produced the payload. New schemes get new ids; ids are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scheme {
    /// TFHE (CGGI) as implemented by Zama TFHE-rs.
    Tfhe,
}

impl Scheme {
    /// Wire identifier.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Tfhe => 1,
        }
    }
}

impl TryFrom<u8> for Scheme {
    type Error = EnvelopeError;
    fn try_from(id: u8) -> Result<Self, Self::Error> {
        match id {
            1 => Ok(Self::Tfhe),
            other => Err(EnvelopeError::UnknownScheme(other)),
        }
    }
}

/// What the payload is. Secret material is its own kind so it can be filtered by inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Secret client key. Must never leave the key owner's trust boundary.
    ClientKey,
    /// Public evaluation (server) key material.
    ServerKey,
    /// A ciphertext.
    Ciphertext,
}

impl Kind {
    /// Wire identifier.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::ClientKey => 1,
            Self::ServerKey => 2,
            Self::Ciphertext => 3,
        }
    }

    /// Whether objects of this kind contain secret-key material.
    #[must_use]
    pub const fn is_secret(self) -> bool {
        matches!(self, Self::ClientKey)
    }
}

impl TryFrom<u8> for Kind {
    type Error = EnvelopeError;
    fn try_from(id: u8) -> Result<Self, Self::Error> {
        match id {
            1 => Ok(Self::ClientKey),
            2 => Ok(Self::ServerKey),
            3 => Ok(Self::Ciphertext),
            other => Err(EnvelopeError::UnknownKind(other)),
        }
    }
}

/// Identifier of a key set. Random, not secret, not authenticated: it detects accidental
/// key mix-ups, it does not stop an adversary who copies it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId([u8; 16]);

impl KeyId {
    /// Wraps raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Decoded envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Scheme family.
    pub scheme: Scheme,
    /// Object kind.
    pub kind: Kind,
    /// Backend-defined value type (`0` for keys).
    pub value_type: u8,
    /// Backend-defined parameter profile id.
    pub profile: u16,
    /// Key set the object belongs to.
    pub key_id: KeyId,
}
