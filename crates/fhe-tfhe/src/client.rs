use crate::binding::{random_key_id, tag_for, Binding};
use crate::codec::{self, Expect};
use crate::{Ciphertext, FheError, FheValue, KeyId, Limits, Profile, ServerKeyPackage};
use fhe_envelope::Kind;
use std::fmt;
use tfhe::prelude::Tagged;
use tfhe::ClientKey;
use zeroize::Zeroizing;

const SECRET: Expect = Expect {
    kind: Kind::ClientKey,
    value_type: 0,
};

/// The secret side: key generation, encryption, decryption and server-key export.
///
/// Keep this inside the data owner's trust boundary. TFHE-rs does not zeroize its key memory
/// on drop; this SDK zeroizes only the buffers it creates ([`ClientKeys::export_secret`]).
pub struct ClientKeys {
    key: ClientKey,
    binding: Binding,
}

impl ClientKeys {
    /// Generates a fresh secret key under `profile` with a random key id.
    ///
    /// # Errors
    /// [`FheError::Randomness`] if the OS cannot supply randomness for the key id.
    pub fn generate(profile: Profile) -> Result<Self, FheError> {
        let binding = Binding {
            profile,
            key_id: random_key_id()?,
        };
        let mut key = ClientKey::generate(profile.config());
        *key.tag_mut() = tag_for(binding.key_id);
        Ok(Self { key, binding })
    }

    /// Parameter profile of this key set.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.binding.profile
    }

    /// Identifier of this key set.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.binding.key_id
    }

    /// Encrypts a plaintext.
    #[must_use]
    pub fn encrypt<T: FheValue>(&self, clear: T::Clear) -> Ciphertext<T> {
        Ciphertext::from_trusted(T::encrypt_with(clear, &self.key), self.binding)
    }

    /// Decrypts a ciphertext produced under this key set.
    ///
    /// # Errors
    /// [`FheError::ProfileMismatch`] or [`FheError::KeyMismatch`] for foreign ciphertexts,
    /// which would otherwise decrypt to meaningless values.
    pub fn decrypt<T: FheValue>(&self, ciphertext: &Ciphertext<T>) -> Result<T::Clear, FheError> {
        self.binding.ensure_matches(ciphertext.binding())?;
        Ok(ciphertext.inner().decrypt_with(&self.key))
    }

    /// Derives the (compressed) public evaluation key to hand to an evaluator.
    #[must_use]
    pub fn server_key(&self) -> ServerKeyPackage {
        ServerKeyPackage::new(self.key.generate_compressed_server_key(), self.binding)
    }

    /// Serializes the **secret** key for storage under the owner's control. The returned
    /// buffer is zeroized on drop; encrypt it at rest.
    ///
    /// # Errors
    /// [`FheError::Serialization`] if the key exceeds `limits.client_key`.
    pub fn export_secret(&self, limits: &Limits) -> Result<Zeroizing<Vec<u8>>, FheError> {
        codec::seal(SECRET, self.binding, &self.key, limits).map(Zeroizing::new)
    }

    /// Restores a secret key exported by [`ClientKeys::export_secret`], checking its
    /// parameters against the declared profile and its tag against the declared key id.
    ///
    /// # Errors
    /// Any envelope, profile, size, parameter or key-id mismatch.
    pub fn import_secret(bytes: &[u8], limits: &Limits) -> Result<Self, FheError> {
        let (binding, payload) = codec::open(bytes, SECRET, limits)?;
        let key: ClientKey = codec::unchecked(payload, limits.client_key)?;
        if key.computation_parameters() != binding.profile.parameters() {
            return Err(FheError::NonConformantKey(binding.profile));
        }
        binding.ensure_tag(key.tag())?;
        Ok(Self { key, binding })
    }
}

impl fmt::Debug for ClientKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientKeys")
            .field("profile", &self.binding.profile)
            .field("key_id", &self.binding.key_id)
            .finish_non_exhaustive()
    }
}
