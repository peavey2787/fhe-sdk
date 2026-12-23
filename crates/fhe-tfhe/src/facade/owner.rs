use super::{Encrypted, FheEvaluator, Plaintext};
use crate::{
    Ciphertext, ClientKeys, Evaluation, FheError, FheValue, KeyId, Limits, Profile,
    ServerKeyPackage,
};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// The default entry point: one object to encrypt, compute and decrypt.
///
/// `Fhe` owns the secret key. Computing with it locally is for a single owner; to let someone
/// else compute, send them [`Fhe::export_evaluation_key`] and they use an [`FheEvaluator`],
/// which never sees the secret key. The evaluation key is derived on first need (seconds).
#[derive(Debug)]
pub struct Fhe {
    client: ClientKeys,
    limits: Limits,
    package: OnceLock<ServerKeyPackage>,
    local: OnceLock<FheEvaluator>,
}

impl Fhe {
    /// New key set under the recommended profile, currently
    /// [`Profile::Integer2x2Tuniform128`]. Pass a profile to [`Fhe::new`] to pin it yourself.
    ///
    /// # Errors
    /// [`FheError::Randomness`] if the OS cannot supply randomness.
    pub fn recommended() -> Result<Self, FheError> {
        Self::new(Profile::Integer2x2Tuniform128)
    }

    /// New key set under `profile`.
    ///
    /// # Errors
    /// [`FheError::Randomness`] if the OS cannot supply randomness.
    pub fn new(profile: Profile) -> Result<Self, FheError> {
        ClientKeys::generate(profile).map(Self::from_client)
    }

    /// Restores a key set saved with [`Fhe::export_secret`].
    ///
    /// # Errors
    /// Any envelope, size, profile, parameter or key-id problem in `bytes`.
    pub fn from_secret(bytes: &[u8]) -> Result<Self, FheError> {
        ClientKeys::import_secret(bytes, &Limits::default()).map(Self::from_client)
    }

    /// Wraps an existing advanced-API key set.
    #[must_use]
    pub fn from_client(client: ClientKeys) -> Self {
        Self {
            client,
            limits: Limits::default(),
            package: OnceLock::new(),
            local: OnceLock::new(),
        }
    }

    /// Replaces the default size limits used for (de)serialization.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self.local = OnceLock::new();
        self
    }

    /// Profile of the key set.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.client.profile()
    }

    /// Identifier of the key set.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.client.key_id()
    }

    /// Encrypts a value; the encrypted type follows the plaintext type.
    #[must_use]
    pub fn encrypt<P: Plaintext>(&self, value: P) -> Encrypted<P> {
        self.client.encrypt::<P::Encrypted>(value)
    }

    /// Decrypts a ciphertext of this key set.
    ///
    /// # Errors
    /// [`FheError::KeyMismatch`] / [`FheError::ProfileMismatch`] for foreign ciphertexts.
    pub fn decrypt<T: FheValue>(&self, ciphertext: &Ciphertext<T>) -> Result<T::Clear, FheError> {
        self.client.decrypt(ciphertext)
    }

    /// Applies `operation` locally; see [`FheEvaluator::map`].
    ///
    /// # Errors
    /// As [`FheEvaluator::map`].
    pub fn map<T: FheValue, U: FheValue>(
        &self,
        input: &Ciphertext<T>,
        operation: impl FnOnce(&T) -> U,
    ) -> Result<Ciphertext<U>, FheError> {
        self.local().map(input, operation)
    }

    /// Combines two ciphertexts locally; see [`FheEvaluator::combine`].
    ///
    /// # Errors
    /// As [`FheEvaluator::map`].
    pub fn combine<A: FheValue, B: FheValue, U: FheValue>(
        &self,
        left: &Ciphertext<A>,
        right: &Ciphertext<B>,
        operation: impl FnOnce(&A, &B) -> U,
    ) -> Result<Ciphertext<U>, FheError> {
        self.local().combine(left, right, operation)
    }

    /// General local computation; see [`crate::Evaluator::evaluate`].
    pub fn evaluate<R>(&self, work: impl FnOnce(&Evaluation) -> R) -> R {
        self.local().evaluate(work)
    }

    /// Bytes a remote party loads with [`FheEvaluator::from_evaluation_key`]. Public material:
    /// it allows computing on, not reading, your ciphertexts.
    ///
    /// # Errors
    /// [`FheError::Serialization`] if it exceeds the server-key limit.
    pub fn export_evaluation_key(&self) -> Result<Vec<u8>, FheError> {
        self.package().to_bytes(&self.limits)
    }

    /// Parses ciphertext bytes; the plaintext type is usually inferred from use.
    ///
    /// # Errors
    /// Any envelope, type, size, profile, conformance or key-id problem.
    pub fn import_ciphertext<P: Plaintext>(&self, bytes: &[u8]) -> Result<Encrypted<P>, FheError> {
        Ciphertext::from_bytes(bytes, &self.limits)
    }

    /// Serializes a ciphertext for transport or storage.
    ///
    /// # Errors
    /// [`FheError::Serialization`] if it exceeds the ciphertext limit.
    pub fn serialize<T: FheValue>(&self, ciphertext: &Ciphertext<T>) -> Result<Vec<u8>, FheError> {
        ciphertext.to_bytes(&self.limits)
    }

    /// Serializes the **secret** key (zeroized on drop). Encrypt it at rest.
    ///
    /// # Errors
    /// [`FheError::Serialization`] if it exceeds the client-key limit.
    pub fn export_secret(&self) -> Result<Zeroizing<Vec<u8>>, FheError> {
        self.client.export_secret(&self.limits)
    }

    fn package(&self) -> &ServerKeyPackage {
        self.package.get_or_init(|| self.client.server_key())
    }

    fn local(&self) -> &FheEvaluator {
        self.local
            .get_or_init(|| FheEvaluator::new(self.package().clone().into_evaluator(), self.limits))
    }
}
