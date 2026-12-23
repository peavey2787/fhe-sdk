use super::{Encrypted, Plaintext};
use crate::{
    Ciphertext, Evaluation, Evaluator, FheError, FheValue, KeyId, Limits, Profile, ServerKeyPackage,
};

/// Evaluation-only facade for a remote party. Built from exported evaluation-key bytes; it
/// cannot hold or obtain the secret key.
#[derive(Debug, Clone)]
pub struct FheEvaluator {
    evaluator: Evaluator,
    limits: Limits,
}

impl FheEvaluator {
    pub(super) fn new(evaluator: Evaluator, limits: Limits) -> Self {
        Self { evaluator, limits }
    }

    /// Loads bytes from [`crate::Fhe::export_evaluation_key`] with default [`Limits`].
    /// Takes seconds: the key is checked and decompressed.
    ///
    /// # Errors
    /// Any envelope, size, profile, conformance or key-id problem in `bytes`.
    pub fn from_evaluation_key(bytes: &[u8]) -> Result<Self, FheError> {
        Self::from_evaluation_key_with(bytes, Limits::default())
    }

    /// As [`FheEvaluator::from_evaluation_key`], with explicit size limits.
    ///
    /// # Errors
    /// As [`FheEvaluator::from_evaluation_key`].
    pub fn from_evaluation_key_with(bytes: &[u8], limits: Limits) -> Result<Self, FheError> {
        let evaluator = ServerKeyPackage::from_bytes(bytes, &limits)?.into_evaluator();
        Ok(Self::new(evaluator, limits))
    }

    /// Profile of the key set.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.evaluator.profile()
    }

    /// Key set this evaluator computes for.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.evaluator.key_id()
    }

    /// Applies `operation` to one ciphertext, e.g. `fhe.map(&x, |x| x * 2u32)`.
    ///
    /// # Errors
    /// [`FheError::KeyMismatch`] / [`FheError::ProfileMismatch`] for foreign inputs or results.
    pub fn map<T: FheValue, U: FheValue>(
        &self,
        input: &Ciphertext<T>,
        operation: impl FnOnce(&T) -> U,
    ) -> Result<Ciphertext<U>, FheError> {
        self.evaluate(|eval| eval.output(operation(eval.input(input)?)))
    }

    /// Combines two ciphertexts, e.g. `fhe.combine(&a, &b, |a, b| a + b)`.
    ///
    /// # Errors
    /// As [`FheEvaluator::map`].
    pub fn combine<A: FheValue, B: FheValue, U: FheValue>(
        &self,
        left: &Ciphertext<A>,
        right: &Ciphertext<B>,
        operation: impl FnOnce(&A, &B) -> U,
    ) -> Result<Ciphertext<U>, FheError> {
        self.evaluate(|eval| eval.output(operation(eval.input(left)?, eval.input(right)?)))
    }

    /// General computations over any number of inputs; see [`Evaluator::evaluate`].
    pub fn evaluate<R>(&self, work: impl FnOnce(&Evaluation) -> R) -> R {
        self.evaluator.evaluate(work)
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
}
