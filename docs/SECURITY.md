# Security model and limitations

**Status: experimental. Not audited. Not production-ready.** Using an established backend does
not make this SDK secure by inheritance, and TFHE-rs itself has no public independent audit
known to this project (see [ASSESSMENT.md](ASSESSMENT.md)).

## What FHE gives you

* **Confidentiality of inputs during computation** against an evaluator who holds only the server
  key, under the hardness assumptions (LWE/GLWE) and parameter estimates published by Zama for the
  pinned profile.

## What it does not give you

* **No correctness.** Nothing proves the evaluator ran the requested function or used the
  intended inputs. A malicious evaluator can return any ciphertext under your key.
* **No integrity or authenticity.** Ciphertexts are malleable. The key id is public and copyable;
  it catches accidents (wrong key, wrong tenant, stale data), not attacks. Sign or MAC envelopes
  at the application layer if you need origin authentication.
* **No zero-knowledge proofs.** Combine with `zk-sdk` or similar if you need verifiability.
* **No protection after decryption.** Revealing decrypted results of evaluator-produced
  ciphertexts to untrusted parties may leak information about the key (IND-CPA-D style attacks);
  keep the decryption oracle private or analyse that use case.
* **No hiding of computation shape**: the evaluator sees types, operations and sizes.

## SDK guarantees (tested)

| Guarantee | Test |
|---|---|
| Ciphertexts from another key set are refused on decrypt, evaluation input and evaluation output | `tests/negative.rs` |
| Envelope key id must match the key id embedded in the TFHE-rs payload | `forged_key_id_*`, `server_key_with_forged_key_id_*` |
| Wrong value type, wrong object kind, unknown profile, unknown format version refused | `tests/negative.rs`, `fhe-envelope` unit tests |
| Truncated, padded, corrupted, oversized inputs refused without panics | both crates |
| Secret-key import checks parameters against the declared profile | `secret_import_*` |
| No parameter choice outside `profile.rs`; no `ConfigBuilder::default()` | `scripts/check_layout.py` |
| Debug output of keys shows only profile and key id | `debug_output_never_contains_key_material` |

## Known limitations

* TFHE-rs's `ClientKey` does not zeroize on drop; only SDK-created export buffers are zeroized.
* A native TFHE-rs value obtained from `Evaluation::input` borrows the ciphertext, not the scope;
  deliberately nesting two evaluators' scopes can compute on a value under the wrong server key.
  The output tag check catches values carrying a foreign tag, but the SDK cannot detect every
  misuse of native values. Do not nest scopes of different evaluators.
* `Fhe` (default API) holds the secret key and, once it computes locally, the evaluation key in
  the same process. That is correct for a single owner computing on their own data; it gives no
  confidentiality against whoever runs that process. Hand computation to others only through
  `export_evaluation_key()` and `FheEvaluator`.
* The decryption failure probability (2^-128 per bootstrap, vendor estimate) is not zero.
* Integer types wrap on overflow (TFHE-rs semantics); the SDK does not add overflow detection.
* Timing: TFHE-rs operations on ciphertexts are data-independent by design, but this SDK makes no
  constant-time claim for plaintext handling around encryption/decryption.

## Accepted dependency advisories

Both are RustSec "unmaintained" notices, not vulnerabilities, and both are reached only through
the pinned TFHE-rs 1.9.0, so they cannot be removed here. Accepted by ID in `deny.toml` and
`.cargo/audit.toml`; every other advisory fails validation. Re-check on each TFHE-rs upgrade.

* RUSTSEC-2025-0141 — `bincode` 1.3.3 is unmaintained. TFHE-rs's safe serialization is built on
  it; size limits and conformance checks are applied by TFHE-rs on top of it.
* RUSTSEC-2024-0436 — `paste` 1.0.15 is unmaintained. Compile-time proc-macro only.

## Licensing

TFHE-rs is BSD-3-Clause-Clear, which grants no patent rights. Zama states that commercial use
requires a patent licence from Zama. Verify the current terms before any commercial deployment.
This SDK is GPL-2.0-or-later, consistent with the rest of the ecosystem.

## Reporting

Report suspected vulnerabilities privately to the repository owner rather than in public issues.
