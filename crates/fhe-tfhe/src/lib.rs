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
//! Homomorphic operations are TFHE-rs's own: [`Evaluation::input`] hands out the native TFHE-rs
//! type (for example [`tfhe::FheUint32`]) so every TFHE-rs operator stays available.
//!
//! ```no_run
//! use fhe_tfhe::{ClientKeys, Limits, Profile, ServerKeyPackage};
//! use tfhe::FheUint32;
//!
//! # fn main() -> Result<(), fhe_tfhe::FheError> {
//! let limits = Limits::default();
//! // Client: generate keys, ship the server key and ciphertexts.
//! let client = ClientKeys::generate(Profile::Integer2x2Tuniform128)?;
//! let server_key = client.server_key().to_bytes(&limits)?;
//! let a = client.encrypt::<FheUint32>(20).to_bytes(&limits)?;
//! let b = client.encrypt::<FheUint32>(22).to_bytes(&limits)?;
//!
//! // Server: no secret key anywhere in this half.
//! let evaluator = ServerKeyPackage::from_bytes(&server_key, &limits)?.into_evaluator();
//! let (a, b) = (fhe_tfhe::Ciphertext::<FheUint32>::from_bytes(&a, &limits)?,
//!               fhe_tfhe::Ciphertext::<FheUint32>::from_bytes(&b, &limits)?);
//! let sum = evaluator.evaluate(|eval| eval.output(eval.input(&a)? + eval.input(&b)?))?;
//!
//! // Client again.
//! assert_eq!(client.decrypt(&sum)?, 42);
//! # Ok(()) }
//! ```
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
mod profile;
mod server;
mod value;

pub use ciphertext::Ciphertext;
pub use client::ClientKeys;
pub use codec::Limits;
pub use error::FheError;
pub use fhe_envelope::KeyId;
pub use profile::{Profile, ProfileInfo};
pub use server::{Evaluation, Evaluator, ServerKeyPackage};
pub use value::FheValue;
