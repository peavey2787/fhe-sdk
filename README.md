# fhe-sdk

General-purpose Fully Homomorphic Encryption SDK for Rust: a thin, application-facing layer
over [Zama TFHE-rs](https://github.com/zama-ai/tfhe-rs) 1.9.0. Usable on its own; it does not
depend on any other repository of the ecosystem.

> **Experimental, not audited, not production-ready.** FHE keeps inputs confidential during
> computation. It does **not** prove the computation was done correctly and is **not** a
> zero-knowledge proof system. See [docs/SECURITY.md](docs/SECURITY.md).

## Why this exists (and why it is thin)

[docs/ASSESSMENT.md](docs/ASSESSMENT.md) compares TFHE-rs, fhe.rs, OpenFHE (+ Rust bindings),
Sunscreen and concrete-core, and concludes that a new FHE implementation or a multi-scheme
abstraction is not justified. What the SDK adds over using TFHE-rs directly:

| Addition | Effect |
|---|---|
| Pinned named `Profile`s with security/cost metadata | No silent parameter choice (`ConfigBuilder::default()` changes with TFHE-rs features) |
| Key binding via a random `KeyId` | Wrong-key decrypt/evaluate is an error, not garbage output |
| `ClientKeys` vs `Evaluator` types | Evaluation side has no path to the secret key |
| `fhe-envelope` framing | Routers/stores can identify, bound and filter objects without TFHE-rs |
| Mandatory safe, conformant deserialization with `Limits` | No unchecked decode path |

Everything else (operators, comparisons, `if_then_else`, casts, …) is TFHE-rs's own API, used on
the native types that `Evaluation::input` returns.

**Honest scope.** Each addition above is a few lines of discipline on top of TFHE-rs, not a
capability TFHE-rs lacks. The SDK's main value is the simple default API below, plus shared
conventions across components that exchange FHE objects. For one application that owns both
sides and is comfortable with TFHE-rs's key roles, TFHE-rs directly is also a sound choice. See
[docs/ASSESSMENT.md §7](docs/ASSESSMENT.md).

## Default API

No key roles to learn: one `Fhe` object encrypts, computes and decrypts. Plaintext types are
inferred.

```rust
use fhe_tfhe::{Fhe, FheEvaluator};

let fhe = Fhe::recommended()?;                       // documented profile, never a silent default
let a = fhe.encrypt(20u32);
let b = fhe.encrypt(22u32);
let sum = fhe.combine(&a, &b, |a, b| a + b)?;        // local computation
assert_eq!(fhe.decrypt(&sum)?, 42);

// Someone else computes; they never receive the secret key.
let remote = FheEvaluator::from_evaluation_key(&fhe.export_evaluation_key()?)?;
let input = remote.import_ciphertext::<u32>(&fhe.serialize(&a)?)?;
let reply = remote.serialize(&remote.map(&input, |x| x * 2u32)?)?;
assert_eq!(fhe.decrypt(&fhe.import_ciphertext::<u32>(&reply)?)?, 40);
```

| Call | Purpose |
|---|---|
| `Fhe::recommended()` / `Fhe::new(profile)` | Create a key set |
| `fhe.encrypt(value)` / `fhe.decrypt(&ct)` | Encrypt / decrypt (`bool`, `u8`..`u64`, `i8`..`i64`) |
| `fhe.map` / `fhe.combine` / `fhe.evaluate` | Encrypted computation on one, two or any number of inputs |
| `fhe.export_evaluation_key()` | Public material for remote computation |
| `FheEvaluator::from_evaluation_key(bytes)` | Remote, evaluation-only side |
| `import_ciphertext::<T>(bytes)` / `serialize(&ct)` | Transport and storage |
| `fhe.export_secret()` / `Fhe::from_secret(bytes)` | Persist the key set (secret; encrypt at rest) |

Closures receive native TFHE-rs types, so every TFHE-rs operator (comparisons, `if_then_else`,
shifts, casts, …) is available. Computing locally with `Fhe` is for a single owner; the
evaluation key is derived on first use (seconds). Large computations on an 8-core desktop take
seconds per multiplication: see [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Advanced API

For callers that manage key distribution and roles themselves; the default API is a facade
over these types and applies the same checks.

```rust
use fhe_tfhe::{Ciphertext, ClientKeys, Limits, Profile, ServerKeyPackage};
use tfhe::FheUint32;

let limits = Limits::default();
let client = ClientKeys::generate(Profile::Integer2x2Tuniform128)?;
let server_key = client.server_key().to_bytes(&limits)?;        // send to evaluator
let a = client.encrypt::<FheUint32>(20).to_bytes(&limits)?;     // send to evaluator

// evaluator
let evaluator = ServerKeyPackage::from_bytes(&server_key, &limits)?.into_evaluator();
let a = Ciphertext::<FheUint32>::from_bytes(&a, &limits)?;
let doubled = evaluator.evaluate(|e| e.output(e.input(&a)? * 2u32))?;

// back at the client
assert_eq!(client.decrypt(&doubled)?, 40);
```

Runnable examples: `cargo run --release -p fhe-tfhe --example quickstart` (default API) and
`--example client_server` (advanced API).

## Layout

* `crates/fhe-envelope` — scheme-agnostic framing, no cryptography.
* `crates/fhe-tfhe` — TFHE facade. Docs: [ARCHITECTURE](docs/ARCHITECTURE.md),
  [SECURITY](docs/SECURITY.md), [COMPATIBILITY](docs/COMPATIBILITY.md),
  [BENCHMARKS](docs/BENCHMARKS.md).

## Validation

```
run-all-windows.cmd [fast|full|bench]     ./run-all-linux.sh [fast|full|bench]
```

`full` (default) = layout/LOC/dependency/parameter policy, `cargo fmt`, `clippy -D warnings`
(pedantic, cognitive complexity ≤ 6), rustdoc `-D warnings`, all tests in release mode,
doctests, `cargo deny`, `cargo audit`. Requires Rust ≥ 1.91.1, Python ≥ 3.11, `cargo-deny`,
`cargo-audit`.

## License

GPL-2.0-or-later. TFHE-rs is BSD-3-Clause-Clear with separate patent terms for commercial use.
