//! The default facade: inferred types, local and remote evaluation, key persistence, and the
//! same key-binding and parsing checks as the advanced API.

use fhe_tfhe::{Fhe, FheError, FheEvaluator, Profile};
use std::sync::OnceLock;
use tfhe::prelude::{FheOrd, IfThenElse};

fn owner() -> &'static Fhe {
    static FHE: OnceLock<Fhe> = OnceLock::new();
    FHE.get_or_init(|| Fhe::recommended().unwrap())
}

fn remote() -> &'static FheEvaluator {
    static REMOTE: OnceLock<FheEvaluator> = OnceLock::new();
    REMOTE.get_or_init(|| {
        let key = owner().export_evaluation_key().unwrap();
        FheEvaluator::from_evaluation_key(&key).unwrap()
    })
}

#[test]
fn plaintext_types_are_inferred() {
    let fhe = owner();
    assert!(fhe.decrypt(&fhe.encrypt(true)).unwrap());
    assert_eq!(fhe.decrypt(&fhe.encrypt(200u8)).unwrap(), 200);
    assert_eq!(fhe.decrypt(&fhe.encrypt(-7i64)).unwrap(), -7);
    assert_eq!(fhe.profile(), Profile::Integer2x2Tuniform128);
}

#[test]
fn local_map_combine_and_evaluate() {
    let fhe = owner();
    let (a, b) = (fhe.encrypt(30u16), fhe.encrypt(12u16));
    let doubled = fhe.map(&a, |x| x * 2u16).unwrap();
    let sum = fhe.combine(&a, &b, |x, y| x + y).unwrap();
    let max = fhe
        .evaluate(|eval| {
            let (x, y) = (eval.input(&a)?, eval.input(&b)?);
            eval.output(x.gt(y).if_then_else(x, y))
        })
        .unwrap();
    assert_eq!(fhe.decrypt(&doubled).unwrap(), 60);
    assert_eq!(fhe.decrypt(&sum).unwrap(), 42);
    assert_eq!(fhe.decrypt(&max).unwrap(), 30);
}

#[test]
fn remote_evaluation_through_bytes_only() {
    let fhe = owner();
    let remote = remote();
    assert_eq!(remote.key_id(), fhe.key_id());
    let wire = fhe.serialize(&fhe.encrypt(9i32)).unwrap();
    let input = remote.import_ciphertext::<i32>(&wire).unwrap();
    let squared = remote.map(&input, |x| x * x).unwrap();
    let reply = remote.serialize(&squared).unwrap();
    assert_eq!(
        fhe.decrypt(&fhe.import_ciphertext::<i32>(&reply).unwrap())
            .unwrap(),
        81
    );
}

#[test]
fn foreign_ciphertexts_are_rejected_by_owner_and_remote() {
    let stranger = Fhe::recommended().unwrap();
    let foreign = stranger.encrypt(1u32);
    let err = owner().decrypt(&foreign).unwrap_err();
    assert!(matches!(err, FheError::KeyMismatch { .. }), "{err}");
    let err = remote().map(&foreign, |x| x + 1u32).unwrap_err();
    assert!(matches!(err, FheError::KeyMismatch { .. }), "{err}");
}

#[test]
fn importing_with_the_wrong_plaintext_type_fails() {
    let fhe = owner();
    let wire = fhe.serialize(&fhe.encrypt(5u32)).unwrap();
    let err = fhe.import_ciphertext::<u64>(&wire).unwrap_err();
    assert!(matches!(err, FheError::UnexpectedValueType { .. }), "{err}");
    assert!(FheEvaluator::from_evaluation_key(&wire).is_err());
}

#[test]
fn secret_round_trip_restores_the_same_key_set() {
    let fhe = owner();
    let restored = Fhe::from_secret(&fhe.export_secret().unwrap()).unwrap();
    assert_eq!(restored.key_id(), fhe.key_id());
    assert_eq!(restored.decrypt(&fhe.encrypt(77u8)).unwrap(), 77);
}
