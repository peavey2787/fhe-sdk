//! Benchmarks of the operations an application pays for. Run with `cargo bench -p fhe-tfhe`.
//! Numbers depend heavily on the CPU (core count, AVX2/AVX-512); see docs/BENCHMARKS.md.

use criterion::Criterion;
use fhe_tfhe::{Ciphertext, ClientKeys, Limits, Profile};
use std::hint::black_box;
use std::time::Duration;
use tfhe::prelude::FheOrd;
use tfhe::FheUint32;

const PROFILE: Profile = Profile::Integer2x2Tuniform128;

fn slow(c: &mut Criterion) {
    let mut group = c.benchmark_group("keys");
    group
        .sample_size(10)
        .measurement_time(Duration::from_secs(20));
    group.bench_function("client_keygen", |b| {
        b.iter(|| ClientKeys::generate(PROFILE).unwrap());
    });
    let client = ClientKeys::generate(PROFILE).unwrap();
    group.bench_function("server_key_derive_compressed", |b| {
        b.iter(|| client.server_key());
    });
    let package = client.server_key();
    group.bench_function("server_key_decompress", |b| {
        b.iter(|| package.clone().into_evaluator());
    });
    group.finish();
}

fn per_value(c: &mut Criterion) {
    let limits = Limits::default();
    let client = ClientKeys::generate(PROFILE).unwrap();
    let evaluator = client.server_key().into_evaluator();
    let a = client.encrypt::<FheUint32>(123_456);
    let b = client.encrypt::<FheUint32>(654_321);
    let bytes = a.to_bytes(&limits).unwrap();

    let mut group = c.benchmark_group("fheuint32");
    group.sample_size(10);
    group.bench_function("encrypt", |bench| {
        bench.iter(|| client.encrypt::<FheUint32>(black_box(7)));
    });
    group.bench_function("decrypt", |bench| {
        bench.iter(|| client.decrypt(&a).unwrap());
    });
    group.bench_function("serialize", |bench| {
        bench.iter(|| a.to_bytes(&limits).unwrap());
    });
    group.bench_function("deserialize_checked", |bench| {
        bench.iter(|| Ciphertext::<FheUint32>::from_bytes(&bytes, &limits).unwrap());
    });
    group.bench_function("add", |bench| {
        bench.iter(|| {
            evaluator
                .evaluate(|e| e.output(e.input(&a)? + e.input(&b)?))
                .unwrap()
        });
    });
    // Same addition on the native TFHE-rs values with the key installed once: the difference
    // to "add" is the SDK's per-call overhead (scope setup, binding checks, wrapping).
    evaluator
        .evaluate(|e| {
            let (lhs, rhs) = (e.input(&a)?, e.input(&b)?);
            group.bench_function("add_native_tfhe", |bench| bench.iter(|| lhs + rhs));
            Ok::<_, fhe_tfhe::FheError>(())
        })
        .unwrap();
    group.bench_function("mul", |bench| {
        bench.iter(|| {
            evaluator
                .evaluate(|e| e.output(e.input(&a)? * e.input(&b)?))
                .unwrap()
        });
    });
    group.bench_function("gt", |bench| {
        bench.iter(|| {
            evaluator
                .evaluate(|e| e.output(e.input(&a)?.gt(e.input(&b)?)))
                .unwrap()
        });
    });
    group.finish();
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    slow(&mut criterion);
    per_value(&mut criterion);
    criterion.final_summary();
}
