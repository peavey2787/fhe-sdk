# Benchmarks

`cargo bench -p fhe-tfhe` (or `run-all-windows.cmd bench` / `./run-all-linux.sh bench`).
Criterion, 10 samples per benchmark; values are the median of criterion's estimate with the
[low, high] confidence bounds.

Measured 2026-12-22 on AMD Ryzen 7 5800X (8 cores / 16 threads), Windows 11, Rust 1.100.1,
TFHE-rs 1.9.0 (CPU, default features plus `integer`, no `nightly-avx512`), profile
`integer-2x2-tuniform-128`. Absolute numbers are host-specific; Zama publishes faster figures
for large server CPUs and GPUs. Treat these as orders of magnitude for this class of desktop CPU.

## Key lifecycle

| Operation | Time |
|---|---|
| `ClientKeys::generate` (secret key only) | 86 µs [71 µs, 102 µs] |
| `ClientKeys::server_key` (derive compressed server key) | 3.35 s [3.04 s, 3.70 s] |
| `ServerKeyPackage::into_evaluator` (decompress) | 1.30 s [0.96 s, 1.61 s] |

The key-lifecycle rows were measured during a run that overlapped other disk/CPU work and have
wide intervals; re-run on a quiet host for precise figures.

## `FheUint32` operations (quiet host)

| Operation | Time |
|---|---|
| encrypt | 10.6 ms [10.0 ms, 11.0 ms] |
| decrypt (incl. key-binding check) | 36 µs [28 µs, 58 µs] |
| serialize to envelope | 1.20 ms [1.08 ms, 1.35 ms] |
| deserialize with all checks (envelope, size, conformance, tag) | 1.14 ms [1.03 ms, 1.27 ms] |
| `a + b` through `Evaluator::evaluate` | 1.03 s [0.98 s, 1.07 s] |
| `a + b` native TFHE-rs, key installed once | 1.08 s [1.04 s, 1.12 s] |
| `a * b` | 5.33 s [5.21 s, 5.45 s] |
| `a > b` | 513 ms [486 ms, 545 ms] |

**SDK overhead** on evaluation is below measurement noise (SDK add vs native add above).

## Sizes

| Object | Bytes |
|---|---|
| Compressed server key envelope | 60,228,305 |
| Secret client key envelope | 31,510 |
| `FheBool` ciphertext envelope | 16,645 |
| `FheInt16` ciphertext envelope | 132,152 |
| `FheUint32` ciphertext envelope | 264,153 |

Envelope overhead is a fixed 36 bytes. Default `Limits` (16 MiB ciphertext, 1 GiB server key,
16 MiB client key) leave headroom for every supported value type.
