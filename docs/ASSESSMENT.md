# FHE implementation assessment and SDK decision

Assessment date: 2026-12-22. Metadata below was queried that day from crates.io, the GitHub
REST API (repository activity and published GitHub Security Advisories) and the RustSec
advisory database (`crates/<name>` directories). Statements about security reviews describe what
this assessment could find; absence of a published audit is not evidence of insecurity, and a
project's own "production ready" wording is **not** treated as independent validation.

## 1. Implementation comparison

| | TFHE-rs (`tfhe`) | fhe.rs (`fhe`, `fhe-math`, `fhe-traits`) | OpenFHE + `openfhe` (openfhe-rs) | Sunscreen (`sunscreen`) | concrete-core |
|---|---|---|---|---|---|
| Schemes | TFHE/CGGI: booleans, short integers, radix/CRT integers (u/i 2..256 bit), strings, programmable bootstrapping | BFV (RNS), leveled, SIMD batching | BFV, BGV, CKKS, DM/CGGI (C++); bindings expose a subset | BFV (via SEAL) with a compiler front-end | TFHE primitives (superseded by TFHE-rs) |
| Computation model | Exact arithmetic/comparison/branching on encrypted integers; unbounded depth via bootstrapping | Exact modular arithmetic, depth bounded by parameters, no bootstrapping | Scheme-dependent; CKKS approximate, BFV/BGV leveled + (limited) bootstrapping | Leveled BFV | Low-level |
| Security basis | Vendor parameter sets (128-bit claimed via lattice estimator, p_fail <= 2^-128 for the `TUNIFORM_2M128` defaults) | Parameter presets documented by the author; README warns it is not audited | HomomorphicEncryption.org standard tables; vendor claims | SEAL defaults | — |
| Implementation | Pure Rust (CPU); CUDA (`gpu`) and FPGA (`hpu`) are optional native backends | Pure Rust | C++ library; Rust via `cxx` bindings, needs a C++ toolchain and a built OpenFHE | Rust + C++ (SEAL) | Rust |
| Latest release | 1.9.0 (2026-12-17); frequent releases, several maintained branches (1.6.x–1.8.x patched 2026-10-19) | 0.1.1 (2025-11-23); repository last pushed 2026-11-20 | Rust crate 0.2.0 (2024-06-26), repo last pushed 2025-02-26; C++ library actively pushed | 0.8.1 (2023-09-11), repo last pushed 2025-08-31 | 1.0.2 (2022-11-30), superseded |
| API stability | 1.x semver; versioned serialization with backward-compatible loading (`tfhe-versionable`) | 0.1 — expect breaking changes | Bindings pre-1.0, tracking a moving C++ API | Pre-1.0, inactive | Frozen/deprecated |
| Published advisories (RustSec / GHSA) | None found | None found | None found | None found | None found |
| Independent audits | No public full independent audit report of TFHE-rs was found in this assessment. Academic work on IND-CPA-D / decryption-failure attacks against exact FHE (2024) drove the move to 2^-128 failure-probability defaults; that is research scrutiny, not an audit | None; author states it is unaudited | OpenFHE has academic scrutiny; no audit of the Rust bindings | None found | None |
| Accelerators | AVX2/AVX-512 CPU, CUDA GPU, Zama HPU (FPGA) | CPU only | CPU (C++ HEXL optional) | CPU | CPU |
| Key ops | keygen (client/server/compressed/public/compact-public), encrypt (secret and public key), decrypt, full evaluation, key compression | keygen incl. relinearization/Galois keys, encrypt, decrypt, evaluation | Full | Full | Low-level |
| Serialization | `safe_serialize` with size limits, type-name headers, version headers and **parameter-conformance** checks; ciphertext and server-key compression | serde/protobuf of types; no conformance layer | Cereal (C++) | serde | bincode |
| WASM | Official JS/WASM client API (`*-js-wasm-api`) for keygen/encrypt/decrypt | Pure Rust, generally compiles | No | No | No |
| License | BSD-3-Clause-Clear (no patent grant; Zama states that commercial use requires a patent licence — verify before deployment) | MIT | BSD-2-Clause | AGPL-3.0-only | BSD-3-Clause-Clear |
| Limitations | Large server keys (tens–hundreds of MB), operations in milliseconds to seconds, Windows/macOS GPU unsupported | Unaudited, no bootstrapping, small community | Native build burden, stale bindings | Inactive, AGPL | Obsolete |

Other projects considered and excluded: `phantom-zone` (multi-party research prototype, repository
no longer reachable via the GitHub API), Microsoft SEAL bindings (C++ native, no maintained Rust
crate), Lattigo (Go).

## 2. Is a separate SDK justified?

Options:

- **A. Use TFHE-rs directly.** Lowest cost. But applications must each re-solve: pinning
  parameters explicitly (TFHE-rs `ConfigBuilder::default()` silently changes its parameter set
  when the `gpu-experimental-pbs` feature is enabled anywhere in the dependency graph), detecting
  that a ciphertext belongs to a different key (decrypting under the wrong key returns garbage
  rather than an error; TFHE-rs tags exist but are never checked), framing objects so that a
  router or store can identify them without linking TFHE-rs, and keeping the secret key out of the
  evaluator's process by construction.
- **B. Thin SDK over one established backend.** Adds exactly those checks and nothing else; all
  TFHE-rs operators stay available on the underlying types.
- **C. Multiple interchangeable backends behind a common trait.** Rejected: TFHE (exact integers,
  bootstrapping, per-op latency) and BFV/CKKS (SIMD slots, depth budgets, rotation keys) have
  different programming models; a shared evaluation trait would hide those constraints. The only
  viable second Rust backend (fhe.rs) is unaudited 0.1 software maintained by one person.
- **D. New FHE implementation.** Rejected; no compelling reason.

**Recommendation: B**, structured so that a future scheme (e.g. BFV) is a *sibling crate* that
shares only the scheme-agnostic envelope format, never an evaluation trait.

## 3. What the SDK adds beyond TFHE-rs (measurable)

1. **Key binding.** Every key set gets a random 128-bit key id (stored in the TFHE-rs tag). Decrypt,
   evaluation input and deserialization reject ciphertexts from another key with a typed error
   instead of producing wrong plaintexts. Tested in `crates/fhe-tfhe/tests/negative.rs`.
2. **Explicit, named profiles.** No default parameter set; a `Profile` must be chosen, carries its
   security level, failure probability and provenance, and maps to a pinned TFHE-rs parameter
   constant rather than `ConfigBuilder::default()`.
3. **Versioned envelope.** A small, dependency-free binary header (`fhe-envelope`) identifying
   scheme, object kind, value type, profile and key id, with strict bounds checks. Routers,
   storage and messaging layers can validate and route objects without linking TFHE-rs.
4. **Role separation in types.** `ClientKeys` (secret) and `Evaluator` (server key only) are
   distinct types; the server-side API has no path to the secret key. Secret-key export is an
   explicitly named call returning zeroizing memory.
5. **Mandatory safe deserialization.** All decoding goes through TFHE-rs `safe_deserialize_conformant`
   with SDK size limits; there is no unchecked decode path.

## 4. Capabilities that remain backend-specific

Exposed as native TFHE-rs types via `Evaluation::input`/`output`, never re-wrapped: all integer
operators, comparisons, `if_then_else`/select, shifts/rotations, casts, encrypted strings,
programmable bootstrapping/lookup tables, compact public-key encryption and ZK proofs of
encryption (`zk-pok`), ciphertext compression lists, noise squashing, re-randomization, GPU/HPU
server keys. BFV/CKKS concepts (slots, rotations, relinearization, levels) would belong only to a
BFV/CKKS crate.

## 5. Security and maintenance risks

- The SDK's security rests on TFHE-rs and its parameter sets; neither has been independently
  audited to this assessment's knowledge. This SDK has not been audited either and is **not
  production-ready**.
- FHE provides confidentiality of inputs during computation only. It does **not** prove that the
  evaluator computed the requested function (no correctness/integrity) and is **not** a
  zero-knowledge proof system. Ciphertexts are malleable; the key id is an accident guard, not
  authentication — an adversary can copy it. Pair with signatures or `zk-sdk` proofs at the
  application layer if integrity is needed.
- Decryption results returned to anyone other than the key owner can leak information
  (IND-CPA-D). Do not reveal decryptions of server-produced ciphertexts to untrusted parties
  without analysing that risk.
- TFHE-rs's `ClientKey` does not zeroize its memory on drop; the SDK zeroizes only buffers it
  creates (exported secret-key bytes).
- Licensing: TFHE-rs patent terms may restrict commercial use.
- Upgrades: envelope v1 records the profile id; TFHE-rs's versioning loads older payloads. A
  TFHE-rs major upgrade requires re-running the compatibility vectors (`testdata/`) and is a
  deliberate change to the pinned version.
- Performance: on an 8-core desktop CPU a 32-bit encrypted addition takes ~1 s and a
  multiplication ~5 s; server-key derivation takes seconds and the compressed server key is
  ~60 MB. See `docs/BENCHMARKS.md`. FHE suits small, latency-tolerant computations.

## 6. Implementation and validation plan

1. `fhe-envelope`: format, parser, exhaustive negative tests. *(done)*
2. `fhe-tfhe`: profiles, key lifecycle, typed ciphertexts, evaluation scope, safe codec. *(done)*
3. Tests: round trips per value type, negative (wrong key, wrong type, wrong profile, truncated,
   oversized, corrupted, unknown version), compatibility vectors, thread-safety. *(done)*
4. Benchmarks with criterion for keygen, encrypt, add, mul, decrypt, serialization. *(done)*
5. `run-all-windows.cmd` / `run-all-linux.sh`: layout and LOC gate, fmt, clippy `-D warnings`,
   tests, docs with `-D warnings`, `cargo deny`, `cargo audit`. *(done)*
6. Not done / future: GPU backend (needs CUDA hardware to validate), WASM client crate,
   BFV sibling crate (only if a real use case needs SIMD batching), external audit.

## 7. Re-assessment after implementation (2026-12-22)

Section 3 overstates the gap. Each addition is a few lines of discipline over TFHE-rs
(`with_custom_parameters`, tag comparison, `safe_deserialize_conformant`), and TFHE-rs already
separates `ClientKey` from `ServerKey`. Benchmarks show no performance difference either way.
Conclusions:

* For one application owning both sides, TFHE-rs used directly is a sound choice.
* The SDK is justified only by (a) a simpler default API for developers who should not need to
  learn FHE key roles to encrypt a value, and (b) shared formats and checks when several
  components exchange FHE objects (`fhe-envelope`).
* Follow-up done: the default facade (`Fhe`, `FheEvaluator`) is implemented over the current
  types, which are now the advanced API; see [ARCHITECTURE.md](ARCHITECTURE.md). It adds no
  measurable performance cost (it delegates to the same evaluator).
