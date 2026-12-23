//! Writes the format-compatibility vectors checked by `tests/compatibility.rs`.
//!
//! Only regenerate when deliberately changing the wire format or the pinned TFHE-rs version,
//! and record the reason in docs/COMPATIBILITY.md. The client key in the vectors is a
//! throwaway test key that protects nothing.
//!
//! `cargo run --release -p fhe-tfhe --example compat_vectors -- testdata/v1`

use fhe_tfhe::{ClientKeys, FheError, Limits, Profile};
use std::path::PathBuf;
use tfhe::{FheBool, FheInt16, FheUint32};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args()
            .nth(1)
            .ok_or("usage: compat_vectors <dir>")?,
    );
    let limits = Limits::default();
    let client = ClientKeys::generate(Profile::Integer2x2Tuniform128)?;
    let files: [(&str, Result<Vec<u8>, FheError>); 4] = [
        (
            "test_client_key.bin",
            client.export_secret(&limits).map(|bytes| bytes.to_vec()),
        ),
        (
            "fheuint32_42.bin",
            client.encrypt::<FheUint32>(42).to_bytes(&limits),
        ),
        (
            "fheint16_minus_300.bin",
            client.encrypt::<FheInt16>(-300).to_bytes(&limits),
        ),
        (
            "fhebool_true.bin",
            client.encrypt::<FheBool>(true).to_bytes(&limits),
        ),
    ];
    std::fs::create_dir_all(&dir)?;
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes?)?;
    }
    println!(
        "wrote vectors for key {} to {}",
        client.key_id(),
        dir.display()
    );
    Ok(())
}
