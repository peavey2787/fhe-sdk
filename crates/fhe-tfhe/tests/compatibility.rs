//! Objects written by an earlier build must keep loading and decrypting. The vectors in
//! `testdata/v1` were produced by `examples/compat_vectors.rs` with envelope format 1 and
//! TFHE-rs 1.9.0; see docs/COMPATIBILITY.md.

use fhe_envelope::{Kind, Scheme};
use fhe_tfhe::{Ciphertext, ClientKeys, Limits, Profile};
use std::path::Path;
use tfhe::{FheBool, FheInt16, FheUint32};

fn vector(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/v1")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

#[test]
fn v1_vectors_load_and_decrypt() {
    let limits = Limits::default();
    let client = ClientKeys::import_secret(&vector("test_client_key.bin"), &limits).unwrap();
    assert_eq!(client.profile(), Profile::Integer2x2Tuniform128);
    let uint = Ciphertext::<FheUint32>::from_bytes(&vector("fheuint32_42.bin"), &limits).unwrap();
    let int =
        Ciphertext::<FheInt16>::from_bytes(&vector("fheint16_minus_300.bin"), &limits).unwrap();
    let flag = Ciphertext::<FheBool>::from_bytes(&vector("fhebool_true.bin"), &limits).unwrap();
    assert_eq!(client.decrypt(&uint).unwrap(), 42);
    assert_eq!(client.decrypt(&int).unwrap(), -300);
    assert!(client.decrypt(&flag).unwrap());
}

#[test]
fn v1_headers_are_stable() {
    let envelope_bytes = vector("fheuint32_42.bin");
    let envelope = fhe_envelope::decode(&envelope_bytes, u64::MAX).unwrap();
    assert_eq!(envelope.header.scheme, Scheme::Tfhe);
    assert_eq!(envelope.header.kind, Kind::Ciphertext);
    assert_eq!(
        (envelope.header.value_type, envelope.header.profile),
        (4, 1)
    );
    let key_bytes = vector("test_client_key.bin");
    let key = fhe_envelope::decode(&key_bytes, u64::MAX).unwrap();
    assert!(key.header.kind.is_secret());
    assert_eq!(key.header.key_id, envelope.header.key_id);
}
