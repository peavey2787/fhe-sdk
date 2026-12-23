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

## Planned default facade (not implemented)

Today every caller manages `ClientKeys`, `ServerKeyPackage`, `Evaluator` and `Ciphertext<T>`
directly. That is the right **advanced** API, but too much for ordinary use. The planned
change adds one facade type over these, so the common path looks like:

```text
let fhe = Fhe::new(Profile::Integer2x2Tuniform128)?;   // or a documented Fhe::recommended()
let ct  = fhe.encrypt(42u32)?;
let out = fhe.evaluate(|x| x * 2u32, &ct)?;            // local evaluation, key held internally
let v: u32 = fhe.decrypt(&out)?;
let evk  = fhe.export_evaluation_key()?;               // bytes for a remote evaluator
let ct2  = fhe.import_ciphertext(&bytes)?;
let wire = fhe.serialize(&ct)?;
```

Rules for the facade:

* It is a facade over the existing types, not a parallel implementation; the key-binding,
  limit and conformance checks stay where they are.
* Plaintext types are inferred (`u8..u64`, `i8..i64`, `bool`) instead of written as
  `Ciphertext<FheUint32>`; the typed API stays available for advanced use.
* No silent parameter choice: a profile is named, or a documented `recommended()` constructor
  states which one it uses.
* The facade that owns the secret key may evaluate locally for single-owner use. Remote
  evaluation still goes through `export_evaluation_key()`; the remote side uses an
  evaluation-only facade that cannot hold a secret key. The client/evaluator split stays real in
  the types, only hidden from the default path.
* TFHE-rs operators remain reachable inside `evaluate` closures, so no capability is lost.

## Extension points (not implemented)

* GPU: TFHE-rs `gpu` feature with a `CudaServerKey`-based evaluator. Not shipped because it cannot
  be validated without CUDA hardware in CI.
* WASM client: TFHE-rs supports client-side keygen/encrypt/decrypt in WASM; a separate thin crate
  would expose `ClientKeys` there.
* Public-key encryption (`CompactPublicKey`), ciphertext list compression, ZK proofs of
  encryption: available through TFHE-rs directly; add SDK wrappers only when a consumer needs
  them bound into the envelope format.
