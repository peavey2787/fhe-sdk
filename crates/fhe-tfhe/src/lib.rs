//! Application-facing TFHE SDK over [Zama TFHE-rs](https://github.com/zama-ai/tfhe-rs).
//!
//! The SDK adds four things on top of TFHE-rs, and deliberately nothing else:
//!
//! * **Pinned, named [`Profile`]s** with explicit security and cost metadata, never
//!   the TFHE-rs default configuration.
//! * **Key binding**: each key set has a random [`KeyId`]; decryption, evaluation inputs and
//!   evaluation outputs reject objects from another key set or profile.
//! * **Role separation**: [`ClientKeys`] hold the secret key; an [`Evaluator`] holds only the
//!   server key and has no path to secret material.
//! * **Safe, versioned serialization** inside an [`fhe_envelope`] frame, always through TFHE-rs
//!   size-limited, parameter-conformant deserialization.
//!
//! # Default API
//!
//! [`Fhe`] is the simple entry point: encrypt, compute, decrypt, export.
//!
//! ```no_run
//! use fhe_tfhe::{Fhe, FheEvaluator};
//!
//! # fn main() -> Result<(), fhe_tfhe::FheError> {
//! let fhe = Fhe::recommended()?;
//! let a = fhe.encrypt(20u32);
//! let b = fhe.encrypt(22u32);
//! let sum = fhe.combine(&a, &b, |a, b| a + b)?;
//! assert_eq!(fhe.decrypt(&sum)?, 42);
//!
//! // Let someone else compute without giving them the secret key:
//! let key = fhe.export_evaluation_key()?;
//! let remote = FheEvaluator::from_evaluation_key(&key)?;
//! let input = remote.import_ciphertext::<u32>(&fhe.serialize(&a)?)?;
//! let doubled = remote.serialize(&remote.map(&input, |x| x * 2u32)?)?;
//! assert_eq!(fhe.decrypt(&fhe.import_ciphertext::<u32>(&doubled)?)?, 40);
//! # Ok(()) }
//! ```
//!
//! Inside `map`, `combine` and `evaluate` the closures receive native TFHE-rs types (for
//! example [`tfhe::FheUint32`]), so every TFHE-rs operator stays available.
//!
//! # Advanced API
//!
//! [`ClientKeys`], [`ServerKeyPackage`], [`Evaluator`] and [`Ciphertext`] expose the roles and
//! objects explicitly for callers that manage key distribution themselves.
//!
//! FHE protects the confidentiality of inputs during computation. It does **not** prove the
//! evaluator computed the requested function, and it is not a zero-knowledge proof system.

// Library code must report failures as errors; tests and benches may abort.
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod binding;
mod ciphertext;
mod client;
mod codec;
mod error;
mod facade;
mod profile;
mod server;
mod value;

pub use ciphertext::Ciphertext;
pub use client::ClientKeys;
pub use codec::Limits;
pub use error::FheError;
pub use facade::{Encrypted, Fhe, FheEvaluator, Plaintext};
pub use fhe_envelope::KeyId;
pub use profile::{Profile, ProfileInfo};
pub use server::{Evaluation, Evaluator, ServerKeyPackage};
pub use value::FheValue;
