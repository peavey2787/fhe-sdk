use crate::binding::Binding;
use crate::{FheError, Profile};
use fhe_envelope::{Header, Kind, Scheme};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tfhe::conformance::ParameterSetConformant;
use tfhe::named::Named;
use tfhe::safe_serialization::{safe_deserialize, safe_deserialize_conformant, safe_serialize};
use tfhe::{Unversionize, Versionize};

/// Upper bounds, in bytes, on serialized payloads. Applied both to the envelope's declared
/// length and to TFHE-rs's own deserializer, so hostile inputs cannot drive large allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest accepted ciphertext payload.
    pub ciphertext: u64,
    /// Largest accepted (compressed) server key payload.
    pub server_key: u64,
    /// Largest accepted secret client key payload.
    pub client_key: u64,
}

impl Default for Limits {
    /// Generous for every value type of the shipped profiles (measured sizes are in
    /// docs/BENCHMARKS.md); tighten them for your own deployment.
    fn default() -> Self {
        Self {
            ciphertext: 16 << 20,
            server_key: 1 << 30,
            client_key: 16 << 20,
        }
    }
}

impl Limits {
    fn for_kind(self, kind: Kind) -> u64 {
        match kind {
            Kind::ClientKey => self.client_key,
            Kind::ServerKey => self.server_key,
            _ => self.ciphertext,
        }
    }
}

/// What a caller expects to find in an envelope.
#[derive(Clone, Copy)]
pub(crate) struct Expect {
    pub(crate) kind: Kind,
    pub(crate) value_type: u8,
}

/// Serializes `object` with TFHE-rs safe serialization and frames it.
pub(crate) fn seal<T: Serialize + Versionize + Named>(
    expect: Expect,
    binding: Binding,
    object: &T,
    limits: &Limits,
) -> Result<Vec<u8>, FheError> {
    let mut payload = Vec::new();
    safe_serialize(object, &mut payload, limits.for_kind(expect.kind))
        .map_err(|err| FheError::Serialization(err.to_string()))?;
    let header = Header {
        scheme: Scheme::Tfhe,
        kind: expect.kind,
        value_type: expect.value_type,
        profile: binding.profile.id(),
        key_id: binding.key_id,
    };
    Ok(fhe_envelope::encode(&header, &payload))
}

/// Validates the frame against `expect`; returns the binding it declares and the payload.
pub(crate) fn open<'a>(
    bytes: &'a [u8],
    expect: Expect,
    limits: &Limits,
) -> Result<(Binding, &'a [u8]), FheError> {
    let envelope = fhe_envelope::decode(bytes, limits.for_kind(expect.kind))?;
    let header = envelope.header;
    if header.scheme != Scheme::Tfhe {
        return Err(FheError::UnexpectedScheme(header.scheme));
    }
    if header.kind != expect.kind {
        return Err(FheError::UnexpectedKind {
            expected: expect.kind,
            found: header.kind,
        });
    }
    if header.value_type != expect.value_type {
        return Err(FheError::UnexpectedValueType {
            expected: expect.value_type,
            found: header.value_type,
        });
    }
    let profile = Profile::from_id(header.profile)?;
    let binding = Binding {
        profile,
        key_id: header.key_id,
    };
    Ok((binding, envelope.payload))
}

/// Size-limited, parameter-conformant TFHE-rs deserialization.
pub(crate) fn conformant<T>(
    payload: &[u8],
    limit: u64,
    parameters: &T::ParameterSet,
) -> Result<T, FheError>
where
    T: DeserializeOwned + Unversionize + Named + ParameterSetConformant,
{
    safe_deserialize_conformant(payload, limit, parameters).map_err(FheError::Deserialization)
}

/// Size-limited TFHE-rs deserialization for types TFHE-rs offers no conformance check for;
/// callers must validate parameters themselves.
pub(crate) fn unchecked<T>(payload: &[u8], limit: u64) -> Result<T, FheError>
where
    T: DeserializeOwned + Unversionize + Named,
{
    safe_deserialize(payload, limit).map_err(FheError::Deserialization)
}
