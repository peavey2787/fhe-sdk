use crate::{Ciphertext, FheValue};

mod sealed {
    pub trait Sealed {}
}

/// A Rust plaintext type the facade can encrypt: `bool`, `u8`..`u64`, `i8`..`i64`.
///
/// Lets callers write `fhe.encrypt(42u32)` instead of naming the TFHE-rs type.
pub trait Plaintext: sealed::Sealed + Copy {
    /// The TFHE-rs encrypted type for this plaintext.
    type Encrypted: FheValue<Clear = Self>;
}

/// The ciphertext of a plaintext type, e.g. `Encrypted<u32>` is `Ciphertext<tfhe::FheUint32>`.
pub type Encrypted<P> = Ciphertext<<P as Plaintext>::Encrypted>;

macro_rules! plaintexts {
    ($($clear:ty => $fhe:ident;)*) => {$(
        impl sealed::Sealed for $clear {}

        impl Plaintext for $clear {
            type Encrypted = tfhe::$fhe;
        }
    )*};
}

plaintexts! {
    bool => FheBool;
    u8 => FheUint8;
    u16 => FheUint16;
    u32 => FheUint32;
    u64 => FheUint64;
    i8 => FheInt8;
    i16 => FheInt16;
    i32 => FheInt32;
    i64 => FheInt64;
}
