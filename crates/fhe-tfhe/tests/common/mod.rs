//! Key sets shared by the tests of one test binary (key generation takes seconds).

use fhe_tfhe::{ClientKeys, Evaluator, Profile};
use std::sync::OnceLock;

pub struct KeySet {
    pub client: ClientKeys,
    pub evaluator: Evaluator,
}

fn make() -> KeySet {
    let client = ClientKeys::generate(Profile::Integer2x2Tuniform128).unwrap();
    let evaluator = client.server_key().into_evaluator();
    KeySet { client, evaluator }
}

/// The primary key set.
pub fn alice() -> &'static KeySet {
    static KEYS: OnceLock<KeySet> = OnceLock::new();
    KEYS.get_or_init(make)
}

/// An independent key set under the same profile.
pub fn bob() -> &'static KeySet {
    static KEYS: OnceLock<KeySet> = OnceLock::new();
    KEYS.get_or_init(make)
}
