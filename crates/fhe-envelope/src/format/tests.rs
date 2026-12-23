use super::*;

const LIMIT: u64 = 1 << 20;

fn sample() -> Header {
    Header {
        scheme: Scheme::Tfhe,
        kind: Kind::Ciphertext,
        value_type: 7,
        profile: 0x0102,
        key_id: KeyId::from_bytes([0xAB; 16]),
    }
}

#[test]
fn round_trip_preserves_header_and_payload() {
    let bytes = encode(&sample(), b"payload");
    let envelope = decode(&bytes, LIMIT).unwrap();
    assert_eq!(envelope.header, sample());
    assert_eq!(envelope.payload, b"payload");
}

#[test]
fn layout_is_stable() {
    let bytes = encode(&sample(), &[9, 9]);
    let mut expected = b"FHEv".to_vec();
    expected.extend_from_slice(&[1, 0, 1, 3, 7, 0, 0x02, 0x01]);
    expected.extend_from_slice(&[0xAB; 16]);
    expected.extend_from_slice(&2u64.to_le_bytes());
    expected.extend_from_slice(&[9, 9]);
    assert_eq!(bytes, expected);
}

#[test]
fn empty_payload_is_valid() {
    let bytes = encode(&sample(), &[]);
    assert_eq!(decode(&bytes, 0).unwrap().payload, &[] as &[u8]);
}

#[test]
fn every_truncation_is_rejected() {
    let bytes = encode(&sample(), b"abc");
    for cut in 0..bytes.len() {
        assert!(
            decode(&bytes[..cut], LIMIT).is_err(),
            "prefix {cut} accepted"
        );
    }
}

#[test]
fn trailing_bytes_are_rejected() {
    let mut bytes = encode(&sample(), b"abc");
    bytes.push(0);
    assert_eq!(
        decode(&bytes, LIMIT),
        Err(EnvelopeError::LengthMismatch {
            declared: 3,
            actual: 4
        })
    );
}

fn corrupt(offset: usize, value: u8) -> Result<Header, EnvelopeError> {
    let mut bytes = encode(&sample(), b"abc");
    bytes[offset] = value;
    decode(&bytes, LIMIT).map(|envelope| envelope.header)
}

#[test]
fn malformed_fields_are_rejected() {
    let cases = [
        (0, b'X', EnvelopeError::BadMagic),
        (4, 2, EnvelopeError::UnsupportedVersion(2)),
        (5, 1, EnvelopeError::UnsupportedVersion(257)),
        (6, 0, EnvelopeError::UnknownScheme(0)),
        (7, 9, EnvelopeError::UnknownKind(9)),
        (9, 1, EnvelopeError::ReservedNonZero(1)),
    ];
    for (offset, value, expected) in cases {
        assert_eq!(corrupt(offset, value), Err(expected), "offset {offset}");
    }
}

#[test]
fn oversized_declaration_is_rejected_before_length_check() {
    let mut bytes = encode(&sample(), b"abc");
    bytes[28..36].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        decode(&bytes, LIMIT),
        Err(EnvelopeError::PayloadTooLarge {
            declared: u64::MAX,
            limit: LIMIT
        })
    );
}

#[test]
fn single_byte_flips_never_panic() {
    let bytes = encode(&sample(), b"payload");
    for index in 0..bytes.len() {
        for bit in 0..8 {
            let mut flipped = bytes.clone();
            flipped[index] ^= 1 << bit;
            let _ = decode(&flipped, LIMIT);
        }
    }
}

#[test]
fn ids_round_trip_and_secret_kind_is_flagged() {
    for kind in [Kind::ClientKey, Kind::ServerKey, Kind::Ciphertext] {
        assert_eq!(Kind::try_from(kind.id()), Ok(kind));
    }
    assert_eq!(Scheme::try_from(Scheme::Tfhe.id()), Ok(Scheme::Tfhe));
    assert!(Kind::ClientKey.is_secret());
    assert!(!Kind::Ciphertext.is_secret() && !Kind::ServerKey.is_secret());
}

#[test]
fn key_id_formats_as_hex() {
    let id = KeyId::from_bytes([0x0f; 16]);
    assert_eq!(id.to_string(), "0f".repeat(16));
    assert_eq!(format!("{id:?}"), format!("KeyId({})", "0f".repeat(16)));
}
