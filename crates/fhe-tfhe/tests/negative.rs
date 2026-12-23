//! Security-focused negative tests: incompatible keys, wrong types and kinds, malformed and
//! hostile serialized inputs, invalid parameters.

mod common;

use common::{alice, bob};
use fhe_envelope::{Header, Kind, HEADER_LEN};
use fhe_tfhe::{Ciphertext, ClientKeys, FheError, Limits, Profile, ServerKeyPackage};
use tfhe::{FheUint32, FheUint8};

fn limits() -> Limits {
    Limits::default()
}

fn ciphertext_bytes() -> Vec<u8> {
    alice()
        .client
        .encrypt::<FheUint32>(42)
        .to_bytes(&limits())
        .unwrap()
}

fn reframe(bytes: &[u8], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let envelope = fhe_envelope::decode(bytes, u64::MAX).unwrap();
    let mut header = envelope.header;
    edit(&mut header);
    fhe_envelope::encode(&header, envelope.payload)
}

#[test]
fn decrypting_another_keys_ciphertext_fails() {
    let foreign = bob().client.encrypt::<FheUint32>(1);
    let err = alice().client.decrypt(&foreign).unwrap_err();
    assert!(matches!(err, FheError::KeyMismatch { .. }), "{err}");
}

#[test]
fn evaluating_another_keys_ciphertext_fails() {
    let foreign = bob().client.encrypt::<FheUint32>(1);
    let result = alice()
        .evaluator
        .evaluate(|eval| eval.input(&foreign).map(|_| ()));
    assert!(matches!(result, Err(FheError::KeyMismatch { .. })));
}

#[test]
fn forged_key_id_in_header_is_caught_by_the_embedded_tag() {
    let forged = reframe(&ciphertext_bytes(), |header| {
        header.key_id = bob().client.key_id();
    });
    let err = Ciphertext::<FheUint32>::from_bytes(&forged, &limits()).unwrap_err();
    assert!(matches!(err, FheError::KeyMismatch { .. }), "{err}");
}

#[test]
fn wrong_value_type_is_rejected() {
    let err = Ciphertext::<FheUint8>::from_bytes(&ciphertext_bytes(), &limits()).unwrap_err();
    assert!(
        matches!(
            err,
            FheError::UnexpectedValueType {
                expected: 2,
                found: 4
            }
        ),
        "{err}"
    );
}

#[test]
fn relabelled_value_type_fails_backend_type_check() {
    let relabelled = reframe(&ciphertext_bytes(), |header| header.value_type = 2);
    let err = Ciphertext::<FheUint8>::from_bytes(&relabelled, &limits()).unwrap_err();
    assert!(matches!(err, FheError::Deserialization(_)), "{err}");
}

#[test]
fn wrong_object_kind_is_rejected() {
    let secret = alice().client.export_secret(&limits()).unwrap();
    let err = Ciphertext::<FheUint32>::from_bytes(&secret, &limits()).unwrap_err();
    assert!(matches!(
        err,
        FheError::UnexpectedKind {
            expected: Kind::Ciphertext,
            ..
        }
    ));
    let err = ServerKeyPackage::from_bytes(&ciphertext_bytes(), &limits()).unwrap_err();
    assert!(matches!(
        err,
        FheError::UnexpectedKind {
            expected: Kind::ServerKey,
            ..
        }
    ));
}

#[test]
fn unknown_profile_is_rejected() {
    let relabelled = reframe(&ciphertext_bytes(), |header| header.profile = 999);
    let err = Ciphertext::<FheUint32>::from_bytes(&relabelled, &limits()).unwrap_err();
    assert!(matches!(err, FheError::UnknownProfile(999)));
    assert!(matches!(
        Profile::from_id(0),
        Err(FheError::UnknownProfile(0))
    ));
}

#[test]
fn corrupted_payload_is_rejected_not_misread() {
    let bytes = ciphertext_bytes();
    for offset in [HEADER_LEN, HEADER_LEN + 8, HEADER_LEN + 40] {
        let mut corrupted = bytes.clone();
        corrupted[offset] ^= 0xFF;
        assert!(
            Ciphertext::<FheUint32>::from_bytes(&corrupted, &limits()).is_err(),
            "{offset}"
        );
    }
}

#[test]
fn truncated_and_padded_inputs_are_rejected() {
    let bytes = ciphertext_bytes();
    for cut in [0, 10, HEADER_LEN, HEADER_LEN + 1, bytes.len() - 1] {
        assert!(
            Ciphertext::<FheUint32>::from_bytes(&bytes[..cut], &limits()).is_err(),
            "{cut}"
        );
    }
    let mut padded = bytes;
    padded.push(0);
    assert!(Ciphertext::<FheUint32>::from_bytes(&padded, &limits()).is_err());
}

#[test]
fn size_limits_apply_to_decoding_and_encoding() {
    let tight = Limits {
        ciphertext: 64,
        ..limits()
    };
    let err = Ciphertext::<FheUint32>::from_bytes(&ciphertext_bytes(), &tight).unwrap_err();
    assert!(matches!(err, FheError::Envelope(_)), "{err}");
    let err = alice()
        .client
        .encrypt::<FheUint32>(1)
        .to_bytes(&tight)
        .unwrap_err();
    assert!(matches!(err, FheError::Serialization(_)), "{err}");
}

#[test]
fn secret_import_rejects_foreign_tag_and_garbage() {
    let secret = alice().client.export_secret(&limits()).unwrap();
    let forged = reframe(&secret, |header| header.key_id = bob().client.key_id());
    let err = ClientKeys::import_secret(&forged, &limits()).unwrap_err();
    assert!(matches!(err, FheError::KeyMismatch { .. }), "{err}");
    let mut garbage = secret.to_vec();
    garbage.truncate(HEADER_LEN + 16);
    assert!(ClientKeys::import_secret(&garbage, &limits()).is_err());
}

#[test]
fn server_key_with_forged_key_id_is_rejected() {
    let bytes = alice().client.server_key().to_bytes(&limits()).unwrap();
    let forged = reframe(&bytes, |header| header.key_id = bob().client.key_id());
    let err = ServerKeyPackage::from_bytes(&forged, &limits()).unwrap_err();
    assert!(matches!(err, FheError::KeyMismatch { .. }), "{err}");
}

#[test]
fn foreign_server_key_results_are_rejected_as_outputs() {
    // A value computed by Bob's evaluator carries Bob's tag; Alice's scope must not adopt it.
    let bob_input = bob().client.encrypt::<FheUint32>(3);
    let bob_sum = bob()
        .evaluator
        .evaluate(|eval| eval.input(&bob_input).map(|x| x + 1u32))
        .unwrap();
    let result = alice().evaluator.evaluate(|eval| eval.output(bob_sum));
    assert!(matches!(result, Err(FheError::KeyMismatch { .. })));
}
