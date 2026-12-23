# Versioning, compatibility and migration

Two independent version axes:

1. **Envelope format** (`fhe_envelope::FORMAT_VERSION`, currently `1`). Readers reject any other
   version. A new format version is introduced only for a header layout change; readers for older
   versions are then kept (and tested with stored vectors) for as long as stored data may exist.
2. **TFHE-rs payload versions**, handled by TFHE-rs's `tfhe-versionable`: newer TFHE-rs releases
   load payloads written by older ones. The SDK pins TFHE-rs exactly (`=1.9.0`); upgrading is a
   deliberate change.

Stable identifiers (never reused or renumbered): scheme `1` = TFHE; kind `1` client key, `2`
server key (compressed), `3` ciphertext; profile `1` = `integer-2x2-tuniform-128`; value types
`1` bool, `2..5` u8/u16/u32/u64, `6..9` i8/i16/i32/i64.

## Compatibility vectors

`testdata/v1/` holds objects written by envelope format 1 with TFHE-rs 1.9.0 (a throwaway test
secret key, a `FheUint32` 42, a `FheInt16` -300 and a `FheBool` true). `tests/compatibility.rs`
must keep loading and decrypting them. When upgrading TFHE-rs:

1. Bump the pin; run the full validation. The existing vectors must still pass.
2. Write a new vector set (`cargo run --release -p fhe-tfhe --example compat_vectors -- testdata/vN`)
   and add it to the test **alongside** the old one; never overwrite old vectors.
3. If a profile's parameters change upstream, add a new `Profile` with a new id; never change
   what an existing id means.

Server keys are not stored as vectors (tens of MB); they are derivable from the client key.

## Migration

Re-encryption from one profile to another requires the secret key (decrypt, then encrypt under
the new key set). There is no server-side profile migration.
