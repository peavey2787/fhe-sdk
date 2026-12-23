//! End-to-end client/server flow with the two roles separated by bytes only.
//!
//! `cargo run --release -p fhe-tfhe --example client_server`

use fhe_tfhe::{Ciphertext, ClientKeys, FheError, Limits, Profile, ServerKeyPackage};
use std::time::Instant;
use tfhe::prelude::FheOrd;
use tfhe::{FheBool, FheUint32};

/// What travels from the client to the server.
struct Request {
    server_key: Vec<u8>,
    salary: Vec<u8>,
    threshold: Vec<u8>,
}

fn client_side(client: &ClientKeys, limits: &Limits) -> Result<Request, FheError> {
    Ok(Request {
        server_key: client.server_key().to_bytes(limits)?,
        salary: client.encrypt::<FheUint32>(85_000).to_bytes(limits)?,
        threshold: client.encrypt::<FheUint32>(60_000).to_bytes(limits)?,
    })
}

/// The server never sees a secret key or a plaintext.
fn server_side(request: &Request, limits: &Limits) -> Result<Vec<u8>, FheError> {
    let evaluator = ServerKeyPackage::from_bytes(&request.server_key, limits)?.into_evaluator();
    let salary = Ciphertext::<FheUint32>::from_bytes(&request.salary, limits)?;
    let threshold = Ciphertext::<FheUint32>::from_bytes(&request.threshold, limits)?;
    let eligible =
        evaluator.evaluate(|eval| eval.output(eval.input(&salary)?.ge(eval.input(&threshold)?)))?;
    eligible.to_bytes(limits)
}

fn main() -> Result<(), FheError> {
    let limits = Limits::default();
    let profile = Profile::Integer2x2Tuniform128;
    println!("profile: {:#?}", profile.info());

    let start = Instant::now();
    let client = ClientKeys::generate(profile)?;
    let request = client_side(&client, &limits)?;
    println!(
        "client keygen + server key + 2 encryptions: {:?}",
        start.elapsed()
    );
    println!(
        "server key: {} bytes, ciphertext: {} bytes",
        request.server_key.len(),
        request.salary.len()
    );

    let start = Instant::now();
    let response = server_side(&request, &limits)?;
    println!("server load + compare: {:?}", start.elapsed());

    let eligible = client.decrypt(&Ciphertext::<FheBool>::from_bytes(&response, &limits)?)?;
    println!("salary >= threshold: {eligible}");
    Ok(())
}
