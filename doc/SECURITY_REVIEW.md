# Security self-assessment and risk register

This document is written and maintained by the project. It is **not** an
independent audit. Its purpose is to say plainly what was checked, what is
known to be weak and what is planned, so that a reviewer can start from the
real picture.

Last updated: 2026-12-03, for version 0.1.1.

## What was checked

| Area | Check | Result |
| --- | --- | --- |
| ML-KEM-1024 correctness | 80 NIST ACVP cases: key generation, encapsulation, decapsulation, key checks | All pass |
| ML-DSA-87 correctness | 160 NIST ACVP cases: key generation, signing, verification | All pass |
| Interoperability | OpenSSL 3.6, both directions, ML-KEM-1024 and ML-DSA-87 | All pass |
| AES-256-GCM correctness | GCM specification cases 13 to 16, FIPS 197 example, 50 cases against OpenSSL | All pass |
| SHA-2 and SHA-3 correctness | FIPS examples, 25 input lengths each against OpenSSL | All pass |
| Platform equivalence | Same outputs on the Dart VM, JavaScript and WebAssembly | All pass |
| Input validation | Wrong lengths, unreduced ML-KEM coefficients, corrupted decapsulation keys, out-of-range ML-DSA secrets, non-canonical hint encodings | Rejected |
| Tampering | Every single-byte change to an AES-GCM message, sampled changes to ML-DSA signatures and ML-KEM ciphertexts | Rejected or implicitly rejected |
| Division-free arithmetic | Compared with `%` and `~/` on every input of the ML-KEM reduction, around every multiple of q for the ML-DSA reduction, and on every residue for the ML-DSA rounding functions. A test scans the lattice code for both operators | All pass |
| Line coverage | `lib/` | 99.8% |

## Risk register

Severity describes the impact if the risk is exploited in a deployment where
it applies.

| ID | Risk | Severity | Status |
| --- | --- | --- | --- |
| R-01 | Division by q on secret values | High | Fixed in 0.1.1 |
| R-02 | Table lookups indexed by secrets in AES and GHASH | Medium | Open |
| R-03 | No constant-time guarantee from the Dart runtime | Medium | Accepted, documented |
| R-04 | Key material cannot be erased from memory | Medium | Accepted, documented |
| R-05 | No independent review | High | Open |
| R-06 | Nonce reuse in AES-GCM by the caller | High | Mitigated by API and documentation |
| R-07 | Weak platform random number generator | High | Accepted, documented |
| R-08 | Fault injection during signing | Low | Mitigated |
| R-09 | Compromise of the release pipeline | High | Mitigated |
| R-10 | Single maintainer | Medium | Open |

### R-01 Division by q on secret values

Version 0.1.0 reduced modulo q with the `%` and `~/` operators on secret
operands. On many processors the division instruction takes a time that
depends on its inputs. This is the class of weakness published as KyberSlash
for the reference implementation of Kyber, where the division in message
compression leaked the secret key to an attacker who could time
decapsulation.

Fixed in 0.1.1. The code under `lib/src/mlkem` and `lib/src/mldsa` no longer
contains either operator.

- ML-KEM reduces with an integer Barrett reduction, in
  `lib/src/mlkem/field.dart`. Message compression takes its quotient the same
  way.
- A product of two ML-DSA residues needs 46 bits, more than shifts handle on
  the web. `lib/src/mldsa/field.dart` multiplies by the reciprocal of q in
  double precision and corrects the result with integer arithmetic.
- The ML-DSA rounding functions use the shift and mask form of the Dilithium
  reference implementation.
- The check that rejects a signature candidate used to compare a secret
  coefficient with the bound on each side of zero, which could reveal its
  sign. It now compares the absolute value.

Evidence: `test/field_arithmetic_test.dart` compares the new arithmetic with
`%` and `~/`, on the whole domain where that is feasible.
`test/no_division_test.dart` fails if either operator returns. The 240 NIST
vectors and the OpenSSL checks pass unchanged.

What this does not show: the fix is at the source level. Nobody has measured
the timing of the compiled code, so R-03 still applies. In particular, we
have no measurement of how the double precision multiplication in ML-DSA
behaves on each processor.

### R-02 Table lookups indexed by secrets in AES and GHASH

`Aes256` looks up the S-box with indices derived from the key and the data,
and GHASH uses a table derived from the hash subkey. Table lookups can leak
through the processor cache to an attacker who shares the machine.

Plan: none yet. A bitsliced AES would remove the S-box lookups at a large
cost in speed and clarity.

### R-03 No constant-time guarantee from the Dart runtime

Even with R-01 and R-02 fixed, the JIT compiler, the garbage collector and
the JavaScript engines on the web can introduce timing differences that the
source code does not show. The package compares authentication tags and
selects the ML-KEM rejection secret without branching on secrets, which is
best effort and nothing more.

### R-04 Key material cannot be erased from memory

Dart has no way to guarantee that a buffer is wiped. Keys may be copied by
the garbage collector and stay in memory after use.

### R-05 No independent review

Nobody outside the project has reviewed the code. Passing test vectors shows
that the output is correct. It says nothing about side channels or misuse
resistance.

### R-06 Nonce reuse in AES-GCM by the caller

Reusing a nonce with the same key breaks GCM. The API takes the nonce as a
required named argument, offers `Aes256Gcm.generateNonce()` and documents the
limit of 2^32 messages per key for random nonces. It does not track nonces
for the caller.

### R-07 Weak platform random number generator

All keys, nonces and signing randomness come from `Random.secure()`. If the
platform generator is weak, so is everything built on it.

### R-08 Fault injection during signing

ML-DSA-87 signing is hedged by default, as FIPS 204 recommends: fresh
randomness is mixed into every signature. That limits what an attacker
learns from induced faults compared with deterministic signing.

### R-09 Compromise of the release pipeline

The package has no runtime dependencies. Every GitHub Action is pinned to a
commit hash. Releases are published from CI with a short-lived OIDC token
that pub.dev accepts for this repository only, behind a manual approval, so
there is no long-lived publishing secret to steal.

### R-10 Single maintainer

The project has one maintainer. Reviews and co-maintainers are welcome.

## Reporting

See [SECURITY.md](../SECURITY.md).
