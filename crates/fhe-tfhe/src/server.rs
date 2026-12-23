use crate::binding::Binding;
use crate::codec::{self, Expect};
use crate::{Ciphertext, FheError, FheValue, KeyId, Limits, Profile};
use fhe_envelope::Kind;
use std::fmt;
use std::marker::PhantomData;
use tfhe::prelude::Tagged;
use tfhe::{with_server_key_as_context, CompressedServerKey, ServerKey};

const SERVER_KEY: Expect = Expect {
    kind: Kind::ServerKey,
    value_type: 0,
};

/// Public evaluation key in its compressed transport form. Contains no secret material.
#[derive(Clone)]
pub struct ServerKeyPackage {
    key: CompressedServerKey,
    binding: Binding,
}

impl ServerKeyPackage {
    pub(crate) fn new(key: CompressedServerKey, binding: Binding) -> Self {
        Self { key, binding }
    }

    /// Parameter profile of the key set.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.binding.profile
    }

    /// Identifier of the key set.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.binding.key_id
    }

    /// Serializes into a versioned envelope.
    ///
    /// # Errors
    /// [`FheError::Serialization`] if the key exceeds `limits.server_key`.
    pub fn to_bytes(&self, limits: &Limits) -> Result<Vec<u8>, FheError> {
        codec::seal(SERVER_KEY, self.binding, &self.key, limits)
    }

    /// Parses an envelope with TFHE-rs parameter-conformance checks against the declared
    /// profile and a tag check against the declared key id.
    ///
    /// # Errors
    /// Any envelope, profile, size, conformance or key-id mismatch.
    pub fn from_bytes(bytes: &[u8], limits: &Limits) -> Result<Self, FheError> {
        let (binding, payload) = codec::open(bytes, SERVER_KEY, limits)?;
        let parameters = binding.profile.config().into();
        let key: CompressedServerKey = codec::conformant(payload, limits.server_key, &parameters)?;
        binding.ensure_tag(key.tag())?;
        Ok(Self { key, binding })
    }

    /// Decompresses into an [`Evaluator`]. CPU-bound; takes seconds for the shipped profile.
    #[must_use]
    pub fn into_evaluator(self) -> Evaluator {
        Evaluator {
            key: self.key.decompress(),
            binding: self.binding,
        }
    }
}

/// The evaluation side. Holds only the server key; cheap to clone (the key is shared) and
/// safe to share between threads.
#[derive(Clone)]
pub struct Evaluator {
    key: ServerKey,
    binding: Binding,
}

impl Evaluator {
    /// Parameter profile of the key set.
    #[must_use]
    pub fn profile(&self) -> Profile {
        self.binding.profile
    }

    /// Identifier of the key set.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.binding.key_id
    }

    /// Runs `work` with this server key installed for the current thread, then restores the
    /// thread's previous state. TFHE-rs operators used inside `work` evaluate under this key;
    /// [`Evaluation`] cannot leave the closure or the thread.
    pub fn evaluate<R>(&self, work: impl FnOnce(&Evaluation) -> R) -> R {
        let scope = Evaluation {
            binding: self.binding,
            _thread_bound: PhantomData,
        };
        with_server_key_as_context(self.key.clone(), || work(&scope))
    }
}

/// Scope inside [`Evaluator::evaluate`]: admits inputs of the evaluator's key set and binds
/// results to it.
pub struct Evaluation {
    binding: Binding,
    _thread_bound: PhantomData<*const ()>,
}

impl Evaluation {
    /// Borrows the native TFHE-rs value of an input after checking it belongs to this key set.
    ///
    /// # Errors
    /// [`FheError::ProfileMismatch`] or [`FheError::KeyMismatch`].
    pub fn input<'c, T: FheValue>(&self, ciphertext: &'c Ciphertext<T>) -> Result<&'c T, FheError> {
        self.binding.ensure_matches(ciphertext.binding())?;
        Ok(ciphertext.inner())
    }

    /// Wraps a TFHE-rs result computed in this scope.
    ///
    /// # Errors
    /// [`FheError::KeyMismatch`] if the value's tag is not this key set's (for example a
    /// value computed under another server key).
    pub fn output<T: FheValue>(&self, value: T) -> Result<Ciphertext<T>, FheError> {
        Ciphertext::bind(value, self.binding)
    }
}

impl fmt::Debug for ServerKeyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_binding(f, "ServerKeyPackage", self.binding)
    }
}

impl fmt::Debug for Evaluator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        debug_binding(f, "Evaluator", self.binding)
    }
}

fn debug_binding(f: &mut fmt::Formatter<'_>, name: &str, binding: Binding) -> fmt::Result {
    f.debug_struct(name)
        .field("profile", &binding.profile)
        .field("key_id", &binding.key_id)
        .finish_non_exhaustive()
}
