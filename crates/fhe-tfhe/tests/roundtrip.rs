//! Positive paths: every value type, serialization, evaluation, key lifecycle, threads.

mod common;

use common::{alice, bob};
use fhe_tfhe::{Ciphertext, ClientKeys, FheValue, Limits, Profile, ServerKeyPackage};
use std::fmt::Debug;
use tfhe::prelude::{FheEq, FheOrd, IfThenElse};
use tfhe::{
    FheBool, FheInt16, FheInt32, FheInt64, FheInt8, FheUint16, FheUint32, FheUint64, FheUint8,
};

fn round_trip<T: FheValue>(clear: T::Clear)
where
    T::Clear: Copy + PartialEq + Debug,
{
    let limits = Limits::default();
    let keys = alice();
    let bytes = keys.client.encrypt::<T>(clear).to_bytes(&limits).unwrap();
    let parsed = Ciphertext::<T>::from_bytes(&bytes, &limits).unwrap();
    assert_eq!(parsed.key_id(), keys.client.key_id());
    assert_eq!(keys.client.decrypt(&parsed).unwrap(), clear);
}

#[test]
fn every_value_type_round_trips_through_bytes() {
    round_trip::<FheBool>(true);
    round_trip::<FheUint8>(u8::MAX);
    round_trip::<FheUint16>(54_321);
    round_trip::<FheUint32>(4_000_000_000);
    round_trip::<FheUint64>(u64::MAX - 1);
    round_trip::<FheInt8>(i8::MIN);
    round_trip::<FheInt16>(-12_345);
    round_trip::<FheInt32>(-2_000_000_000);
    round_trip::<FheInt64>(i64::MIN + 1);
}

#[test]
fn arithmetic_comparison_and_selection_evaluate_correctly() {
    let keys = alice();
    let a = keys.client.encrypt::<FheUint32>(1_000);
    let b = keys.client.encrypt::<FheUint32>(7);
    let (sum, product, greater, larger) = keys
        .evaluator
        .evaluate(|eval| {
            let (x, y) = (eval.input(&a)?, eval.input(&b)?);
            let greater = x.gt(y);
            let larger = greater.if_then_else(x, y);
            Ok::<_, fhe_tfhe::FheError>((
                eval.output(x + y)?,
                eval.output(x * y)?,
                eval.output(greater)?,
                eval.output(larger)?,
            ))
        })
        .unwrap();
    assert_eq!(keys.client.decrypt(&sum).unwrap(), 1_007);
    assert_eq!(keys.client.decrypt(&product).unwrap(), 7_000);
    assert!(keys.client.decrypt(&greater).unwrap());
    assert_eq!(keys.client.decrypt(&larger).unwrap(), 1_000);
}

#[test]
fn wrapping_overflow_is_backend_semantics_not_hidden() {
    let keys = alice();
    let a = keys.client.encrypt::<FheUint8>(200);
    let sum = keys
        .evaluator
        .evaluate(|eval| eval.output(eval.input(&a)? + eval.input(&a)?))
        .unwrap();
    assert_eq!(
        keys.client.decrypt(&sum).unwrap(),
        144,
        "u8 addition wraps (400 mod 256)"
    );
}

#[test]
fn server_key_round_trips_and_evaluates() {
    let limits = Limits::default();
    let keys = alice();
    let bytes = keys.client.server_key().to_bytes(&limits).unwrap();
    let package = ServerKeyPackage::from_bytes(&bytes, &limits).unwrap();
    assert_eq!(package.key_id(), keys.client.key_id());
    assert_eq!(package.profile(), Profile::Integer2x2Tuniform128);
    let evaluator = package.into_evaluator();
    let a = keys.client.encrypt::<FheUint16>(300);
    let doubled = evaluator
        .evaluate(|eval| eval.output(eval.input(&a)? * 2u16))
        .unwrap();
    assert_eq!(keys.client.decrypt(&doubled).unwrap(), 600);
}

#[test]
fn secret_key_export_import_preserves_identity() {
    let limits = Limits::default();
    let keys = alice();
    let exported = keys.client.export_secret(&limits).unwrap();
    let restored = ClientKeys::import_secret(&exported, &limits).unwrap();
    assert_eq!(restored.key_id(), keys.client.key_id());
    let ciphertext = keys.client.encrypt::<FheInt32>(-99);
    assert_eq!(restored.decrypt(&ciphertext).unwrap(), -99);
    let fresh = restored.encrypt::<FheInt32>(5);
    assert_eq!(keys.client.decrypt(&fresh).unwrap(), 5);
}

#[test]
fn evaluator_is_shareable_across_threads() {
    let keys = alice();
    let inputs: Vec<_> = (0u32..4)
        .map(|i| keys.client.encrypt::<FheUint32>(i))
        .collect();
    let outputs: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = inputs
            .iter()
            .map(|input| {
                let evaluator = keys.evaluator.clone();
                scope.spawn(move || {
                    evaluator.evaluate(|eval| eval.output(eval.input(input)? + 10u32))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap().unwrap())
            .collect()
    });
    for (i, output) in (0u32..).zip(&outputs) {
        assert_eq!(keys.client.decrypt(output).unwrap(), i + 10);
    }
}

#[test]
fn equality_on_signed_values() {
    let keys = alice();
    let a = keys.client.encrypt::<FheInt8>(-5);
    let b = keys.client.encrypt::<FheInt8>(-5);
    let equal = keys
        .evaluator
        .evaluate(|eval| eval.output(eval.input(&a)?.eq(eval.input(&b)?)))
        .unwrap();
    assert!(keys.client.decrypt(&equal).unwrap());
}

#[test]
fn debug_output_never_contains_key_material() {
    let keys = alice();
    let shown = format!("{:?}", keys.client);
    assert!(shown.starts_with("ClientKeys {") && shown.contains("key_id") && shown.len() < 200);
    assert!(format!("{:?}", keys.evaluator).len() < 200);
}

#[test]
fn independent_key_sets_have_distinct_ids() {
    assert_ne!(alice().client.key_id(), bob().client.key_id());
    assert_eq!(alice().evaluator.key_id(), alice().client.key_id());
}
