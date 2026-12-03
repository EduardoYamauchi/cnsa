# Changelog

## 0.1.1

- ML-KEM-1024 and ML-DSA-87 no longer divide secret values. Modular
  reduction, message compression and the ML-DSA rounding functions now use
  multiplications, shifts and masks. Division by a secret was the cause of
  the KyberSlash timing attacks, and it was risk R-01 of the
  [risk register](doc/SECURITY_REVIEW.md).
- ML-DSA-87 signing no longer branches on the sign of a secret coefficient
  when it rejects a candidate signature.
- A test now fails if a division operator returns to the lattice code.
- The README documents `dart pub global activate cnsa`.

The API and every output are unchanged.

## 0.1.0

First release.

- ML-KEM-1024 key generation, encapsulation and decapsulation (FIPS 203).
- ML-DSA-87 key generation, signing and verification, with hedged and
  deterministic signing and optional context strings (FIPS 204).
- AES-256-GCM with 96-bit nonces and 128-bit tags (FIPS 197, SP 800-38D).
- SHA-384 and SHA-512, one-shot and incremental (FIPS 180-4).
- `dart run cnsa:audit`, a command that reports algorithms outside CNSA 2.0
  in the Dart source of a project.
- Checked against the NIST ACVP vectors for ML-KEM-1024 and ML-DSA-87 and
  against OpenSSL 3.6.
- Runs on the Dart VM and on the web, compiled to JavaScript or WebAssembly.

Not audited. Not FIPS 140-3 validated.
