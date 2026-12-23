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
capability TFHE-rs lacks. For a single application that owns both sides, using TFHE-rs directly
with explicit parameters, tag checks and `safe_deserialize_conformant` is a reasonable choice.
The SDK is meant to earn its place through a simpler default API (below) and shared conventions
across components that exchange FHE objects. See [docs/ASSESSMENT.md §7](docs/ASSESSMENT.md).

## Planned default API (not yet implemented)

Ordinary use should not require understanding client keys, server-key packages or typed
ciphertext wrappers. The planned facade gives a simple surface by default; today's types remain
the advanced API.

| Planned call | Purpose |
|---|---|
| `fhe.encrypt(data)` | Encrypt data |
| `fhe.decrypt(ciphertext)` | Decrypt data |
| `fhe.evaluate(...)` | Perform encrypted computations |
| `fhe.export_evaluation_key()` | Export material for remote computation |
| `fhe.import_ciphertext(...)` | Import encrypted data |
| `fhe.serialize(...)` | Serialize encrypted objects |

The client/evaluator split becomes an internal concept and an advanced API rather than a
prerequisite. Constraints the facade keeps: the profile is still named explicitly (a documented
"recommended" constructor, never a silent default); a facade that holds the secret key and
evaluates locally is for single-owner use, while remote evaluation still means exporting the
evaluation key to a process that never receives the secret key. Design notes:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#planned-default-facade-not-implemented).

## Current API (advanced)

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

Runnable examples: `cargo run --release -p fhe-tfhe --example client_server`.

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
