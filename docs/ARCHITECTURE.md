# Architecture

Decision record and rationale: [ASSESSMENT.md](ASSESSMENT.md). Summary: a thin SDK over Zama
TFHE-rs (option B), with a scheme-agnostic framing crate so a future scheme can be added as a
sibling crate without a shared evaluation trait.

## Crates

```
fhe-sdk/
├── crates/fhe-envelope   framing only: magic, version, scheme, kind, value type, profile, key id,
│                         bounded payload. Depends on thiserror only. No cryptography.
└── crates/fhe-tfhe       the TFHE facade
    ├── facade/           default API: Fhe (owner), FheEvaluator (remote), Plaintext
    ├── profile.rs        Profile (pinned TFHE-rs parameter constant) + ProfileInfo metadata
    ├── binding.rs        (profile, key id) binding, TFHE-rs tag <-> KeyId, random key ids
    ├── client.rs         ClientKeys: keygen, encrypt, decrypt, server-key derivation,
    │                     secret export/import (zeroizing)
    ├── server.rs         ServerKeyPackage (compressed transport form), Evaluator,
    │                     Evaluation scope (input/output checks)
    ├── ciphertext.rs     Ciphertext<T>: bound ciphertext + checked (de)serialization
    ├── value.rs          sealed FheValue: Bool, Uint8..64, Int8..64 and their wire codes
    ├── codec.rs          envelope <-> TFHE-rs safe serialization, Limits
    └── error.rs          FheError
```

No crate depends on `accountable-state`, `anti-cheat`, `hydra-msg`, `p2p-net`, `zk-sdk` or any
storage or networking layer, and none of them is needed to use this one.

## Data flow and trust boundaries

```
 data owner (trusted with secret)              evaluator (untrusted with data)
 ─────────────────────────────────             ───────────────────────────────
 ClientKeys::generate(profile)
   ├─ server_key() ──► ServerKeyPackage ─bytes─► ServerKeyPackage::from_bytes
   │                                               └─ into_evaluator() ─► Evaluator
   ├─ encrypt::<T>() ─► Ciphertext<T> ──bytes───► Ciphertext::<T>::from_bytes
   │                                             Evaluator::evaluate(|e| {
   │                                                 e.input(&ct)?  ─► &tfhe::T (native ops)
   │                                                 e.output(value) ─► Ciphertext<T>
   │                                             })
   └─ decrypt(&ct) ◄──────────────────bytes───── Ciphertext::to_bytes
```

The evaluator-side types have no field, method or constructor that yields secret-key material.
`ClientKeys` and the secret envelope `Kind::ClientKey` are the only secret-bearing items.

## Design rules

* **No common evaluation trait.** Operations are TFHE-rs's own operator implementations on the
  native types. A future BFV crate would expose BFV concepts (slots, rotations, levels) directly.
* **No default profile.** `Profile` has no `Default`; parameter constants appear only in
  `profile.rs` (enforced by `scripts/check_layout.py`).
* **One decoding path.** Every decode is envelope check → `safe_deserialize_conformant` (or, for
  the client key, which TFHE-rs gives no conformance check, `safe_deserialize` followed by an
  explicit parameter comparison) → tag/key-id check.
* **Thread safety.** `Evaluator` is `Send + Sync` and cheap to clone (TFHE-rs shares the key via
  `Arc`). TFHE-rs keeps the active server key in thread-local state; `Evaluator::evaluate`
  installs it for the closure and restores the previous state afterwards, including on panic.
  `Evaluation` is `!Send`/`!Sync`, so the scope cannot be moved to a thread without the key.
* **Resource limits.** `Limits` bounds every payload before allocation, both in the envelope
  and in TFHE-rs's deserializer.

## Integration with the wider ecosystem (interfaces, not dependencies)

* **Messaging / networking / storage** (`hydra-msg`, `p2p-net`, a future storage layer): carry
  envelope bytes as opaque blobs. They may depend on `fhe-envelope` alone to route, size-check
  and refuse secret-key envelopes (`Kind::is_secret`) without linking TFHE-rs.
* **Verifiable computation** (`zk-sdk`): FHE gives confidentiality only. An application wanting
  correctness must add its own proof or re-execution scheme; the envelope bytes are stable inputs
  for hashing/commitments. This SDK takes no dependency on `zk-sdk`.
* **Accountable state**: ciphertext envelopes can be committed to like any other bytes; FHE adds
  no accountability by itself.

## Default facade

`src/facade/` puts a simple API over the advanced types; it is not a parallel implementation, so
key-binding, limit and conformance checks apply unchanged.

* `Fhe` owns a `ClientKeys`. `encrypt`/`decrypt` infer the TFHE-rs type from the plaintext
  (`Plaintext` trait, `Encrypted<P>` = `Ciphertext<P::Encrypted>`). `map`, `combine` and
  `evaluate` run locally on an evaluator derived lazily from the key set (`OnceLock`), so
  callers who never compute never pay for server-key derivation.
* `FheEvaluator` is the evaluation-only side, built from `export_evaluation_key()` bytes. It
  holds an `Evaluator` and `Limits` and nothing secret. `Fhe` delegates its local computation
  to an internal `FheEvaluator`, so both sides share one code path.
* No silent parameter choice: `Fhe::recommended()` documents the profile it uses;
  `Fhe::new(profile)` pins one explicitly.
* The client/evaluator split stays real in the types; the facade only hides it from the
  default path. Local evaluation in the key owner's process is for single-owner use.
* Closures receive native TFHE-rs types, so no TFHE-rs capability is lost.

## Extension points (not implemented)

* GPU: TFHE-rs `gpu` feature with a `CudaServerKey`-based evaluator. Not shipped because it cannot
  be validated without CUDA hardware in CI.
* WASM client: TFHE-rs supports client-side keygen/encrypt/decrypt in WASM; a separate thin crate
  would expose `ClientKeys` there.
* Public-key encryption (`CompactPublicKey`), ciphertext list compression, ZK proofs of
  encryption: available through TFHE-rs directly; add SDK wrappers only when a consumer needs
  them bound into the envelope format.
