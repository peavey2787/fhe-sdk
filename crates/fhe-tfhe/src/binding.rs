use crate::{FheError, Profile};
use fhe_envelope::KeyId;
use tfhe::Tag;

/// The (profile, key set) pair every key and ciphertext belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Binding {
    pub(crate) profile: Profile,
    pub(crate) key_id: KeyId,
}

impl Binding {
    /// Accepts `other` only if it belongs to the same profile and key set as `self`.
    pub(crate) fn ensure_matches(self, other: Self) -> Result<(), FheError> {
        if self.profile != other.profile {
            return Err(FheError::ProfileMismatch {
                expected: self.profile,
                found: other.profile,
            });
        }
        ensure_key(self.key_id, other.key_id)
    }

    /// Accepts a TFHE-rs object only if its tag carries this binding's key id.
    pub(crate) fn ensure_tag(self, tag: &Tag) -> Result<(), FheError> {
        ensure_key(self.key_id, key_id_of(tag))
    }
}

/// Fresh random key id from the operating system.
pub(crate) fn random_key_id() -> Result<KeyId, FheError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| FheError::Randomness(err.to_string()))?;
    Ok(KeyId::from_bytes(bytes))
}

/// Writes a key id into a TFHE-rs tag (which TFHE-rs propagates to keys and ciphertexts).
pub(crate) fn tag_for(key_id: KeyId) -> Tag {
    let mut tag = Tag::default();
    tag.set_data(key_id.as_bytes());
    tag
}

/// Reads a key id from a tag; a tag of any other length maps to the all-zero id, which no
/// SDK key ever has with overwhelming probability, so it fails the comparison.
fn key_id_of(tag: &Tag) -> KeyId {
    <[u8; 16]>::try_from(tag.data()).map_or(KeyId::from_bytes([0; 16]), KeyId::from_bytes)
}

fn ensure_key(expected: KeyId, found: KeyId) -> Result<(), FheError> {
    if expected == found {
        Ok(())
    } else {
        Err(FheError::KeyMismatch { expected, found })
    }
}
