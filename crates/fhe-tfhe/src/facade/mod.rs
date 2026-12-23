//! The default, simple API. It is a facade over the advanced types ([`crate::ClientKeys`],
//! [`crate::Evaluator`], [`crate::Ciphertext`]); every check they perform still applies.

mod evaluator;
mod owner;
mod plaintext;

pub use evaluator::FheEvaluator;
pub use owner::Fhe;
pub use plaintext::{Encrypted, Plaintext};
