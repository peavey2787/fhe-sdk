use crate::binding::Binding;
use crate::codec::{self, Expect};
use crate::{FheError, FheValue, KeyId, Limits, Profile};
use fhe_envelope::Kind;
use std::fmt;

/// A TFHE-rs ciphertext bound to the profile and key set that produced it.
///
/// Holds no secret material and may be sent to any party. Its key id is an accident guard,
/// not authentication: ciphertexts are malleable and the id can be copied.
#[derive(Clone)]
pub struct Ciphertext<T: FheValue> {
    inner: T,
    binding: Binding,
}

impl<T: FheValue> Ciphertext<T> {
    pub(crate) fn bind(inner: T, binding: Binding) -> Result<Self, FheError> {
        binding.ensure_tag(inner.tag())?;
        Ok(Self { inner, binding })
    }

    /// For values just encrypted under the key that owns `binding`: TFHE-rs copies the key's
    /// tag into every ciphertext it encrypts, so the tag matches by construction.
    pub(crate) fn from_trusted(inner: T, binding: Binding) -> Self {
        Self { inner, binding }
    }

    pub(crate) fn inner(&self) -> &T {
        &self.inner
    }

    pub(crate) fn binding(&self) -> Binding {
        self.binding
    }

    /// Profile the ciphertext was produced under.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.binding.profile
    }

    /// Key set the ciphertext belongs to.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.binding.key_id
    }

    /// Serializes into a versioned envelope.
    ///
    /// # Errors
    /// [`FheError::Serialization`] if the ciphertext exceeds `limits.ciphertext`.
    pub fn to_bytes(&self, limits: &Limits) -> Result<Vec<u8>, FheError> {
        codec::seal(Self::expect(), self.binding, &self.inner, limits)
    }

    /// Parses an envelope, enforcing value type, known profile, size limits, TFHE-rs parameter
    /// conformance and that the embedded tag matches the declared key id.
    ///
    /// # Errors
    /// Any envelope, type, profile, conformance or key-id mismatch.
    pub fn from_bytes(bytes: &[u8], limits: &Limits) -> Result<Self, FheError> {
        let (binding, payload) = codec::open(bytes, Self::expect(), limits)?;
        let parameters = T::conformance(binding.profile.parameters());
        let inner = codec::conformant::<T>(payload, limits.ciphertext, &parameters)?;
        Self::bind(inner, binding)
    }

    fn expect() -> Expect {
        Expect {
            kind: Kind::Ciphertext,
            value_type: T::TYPE_CODE,
        }
    }
}

impl<T: FheValue> fmt::Debug for Ciphertext<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ciphertext")
            .field("type", &T::NAME)
            .field("profile", &self.binding.profile)
            .field("key_id", &self.binding.key_id)
            .finish_non_exhaustive()
    }
}
