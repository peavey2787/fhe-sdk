use serde::de::DeserializeOwned;
use serde::Serialize;
use tfhe::conformance::ParameterSetConformant;
use tfhe::named::Named;
use tfhe::prelude::{FheDecrypt, FheEncrypt, Tagged};
use tfhe::shortint::AtomicPatternParameters;
use tfhe::{ClientKey, Unversionize, Versionize};

mod sealed {
    pub trait Sealed {}
}

/// A TFHE-rs encrypted type the SDK can encrypt, decrypt and serialize.
///
/// Implemented for [`tfhe::FheBool`], [`tfhe::FheUint8`]..[`tfhe::FheUint64`] and
/// [`tfhe::FheInt8`]..[`tfhe::FheInt64`]. Sealed: the type code is part of the wire format.
pub trait FheValue:
    sealed::Sealed
    + Serialize
    + DeserializeOwned
    + Versionize
    + Unversionize
    + Named
    + ParameterSetConformant
    + Tagged
{
    /// The plaintext type.
    type Clear;
    /// Wire type code; stable forever once released.
    const TYPE_CODE: u8;

    /// Conformance parameters every deserialized value must satisfy.
    fn conformance(parameters: AtomicPatternParameters) -> Self::ParameterSet;
    /// Encrypts under a secret key.
    fn encrypt_with(clear: Self::Clear, key: &ClientKey) -> Self;
    /// Decrypts under a secret key.
    fn decrypt_with(&self, key: &ClientKey) -> Self::Clear;
}

macro_rules! fhe_values {
    ($($fhe:ident => $clear:ty, $code:literal;)*) => {$(
        impl sealed::Sealed for tfhe::$fhe {}

        impl FheValue for tfhe::$fhe {
            type Clear = $clear;
            const TYPE_CODE: u8 = $code;

            fn conformance(parameters: AtomicPatternParameters) -> Self::ParameterSet {
                parameters.into()
            }

            fn encrypt_with(clear: $clear, key: &ClientKey) -> Self {
                <Self as FheEncrypt<$clear, ClientKey>>::encrypt(clear, key)
            }

            fn decrypt_with(&self, key: &ClientKey) -> $clear {
                <Self as FheDecrypt<$clear>>::decrypt(self, key)
            }
        }
    )*};
}

fhe_values! {
    FheBool => bool, 1;
    FheUint8 => u8, 2;
    FheUint16 => u16, 3;
    FheUint32 => u32, 4;
    FheUint64 => u64, 5;
    FheInt8 => i8, 6;
    FheInt16 => i16, 7;
    FheInt32 => i32, 8;
    FheInt64 => i64, 9;
}
