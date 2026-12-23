//! The default API in a few lines.
//!
//! `cargo run --release -p fhe-tfhe --example quickstart`

use fhe_tfhe::{Fhe, FheError, FheEvaluator};

fn main() -> Result<(), FheError> {
    // Your side: keys, encryption, decryption.
    let fhe = Fhe::recommended()?;
    let price = fhe.encrypt(1_250u32);
    let quantity = fhe.encrypt(3u32);

    // Compute locally ...
    let total = fhe.combine(&price, &quantity, |p, q| p * q)?;
    println!("local total: {}", fhe.decrypt(&total)?);

    // ... or let someone else compute without the secret key.
    let remote = FheEvaluator::from_evaluation_key(&fhe.export_evaluation_key()?)?;
    let input = remote.import_ciphertext::<u32>(&fhe.serialize(&price)?)?;
    let discounted = remote.serialize(&remote.map(&input, |p| p - 100u32)?)?;
    println!(
        "remote discounted price: {}",
        fhe.decrypt(&fhe.import_ciphertext::<u32>(&discounted)?)?
    );
    Ok(())
}
