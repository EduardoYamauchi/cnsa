# Security self-assessment and risk register

This document is written and maintained by the project. It is **not** an
independent audit. Its purpose is to say plainly what was checked, what is
known to be weak and what is planned, so that a reviewer can start from the
real picture.

Last updated: 2026-12-11, for version 1.5.0.

## What was checked

| Area | Check | Result |
| --- | --- | --- |
| ML-KEM-1024 correctness | 80 NIST ACVP cases and 580 Wycheproof cases: key generation, encapsulation, decapsulation, key checks, malformed inputs | All pass |
| ML-DSA-87 correctness | 160 NIST ACVP cases and 406 Wycheproof cases: key generation, signing, verification, malformed inputs | All pass |
| AES-256-GCM correctness | 750 NIST CAVP cases, 66 Wycheproof cases, GCM specification cases 13 to 16, FIPS 197 example, 50 cases against OpenSSL | All pass |
| SHA-384 and SHA-512 correctness | 1166 NIST ACVP cases, including the Monte Carlo test and eight inputs of 1 GiB to 8 GiB, FIPS examples, 25 input lengths against OpenSSL | All pass |
| HMAC and HKDF correctness | 348 Wycheproof HMAC cases with SHA-384 and SHA-512, truncated tags included, 166 Wycheproof HKDF cases, test case 2 of RFC 4231, OpenSSL on ten key lengths and seven output lengths for each hash | All pass |
| SHA-3 and SHAKE correctness | FIPS 202 example, 25 input lengths against OpenSSL | All pass |
| LMS verification | 16 NIST ACVP cases, the six test cases of RFC 8554 and RFC 9858, tampering with every field, every parameter set code | All pass |
| Key encodings | Round trips, the three private key forms, strict DER, Wycheproof PKCS #8 and SubjectPublicKeyInfo cases, OpenSSL in both directions | All pass |
| Interoperability | OpenSSL 3.6, both directions, ML-KEM-1024 and ML-DSA-87, keys, key files, ciphertexts and signatures | All pass |
| Platform equivalence | Same outputs on the Dart VM, JavaScript and WebAssembly. A Flutter app with 25 checks on an iOS simulator and an Android emulator | All pass |
| Input validation | Wrong lengths, unreduced ML-KEM coefficients, corrupted decapsulation keys, out-of-range ML-DSA secrets, non-canonical hint encodings, inconsistent private keys | Rejected |
| Tampering | Every single-byte change to an AES-GCM message, sampled changes to ML-DSA signatures and ML-KEM ciphertexts | Rejected or implicitly rejected |
| Fuzzing | About 40,000 damaged inputs per run on three platforms, and runs of 1.5 and 1.6 million: DER, PEM, Base64, key files, raw keys, ciphertexts, signatures, LMS keys | No defect found. See [Fuzzing](#fuzzing) |
| Division-free arithmetic | Compared with `%` and `~/` on every input of the ML-KEM reduction, around every multiple of q for the ML-DSA reduction, and on every residue for the ML-DSA rounding functions. A test scans the lattice code for both operators | All pass |
| Timing | A statistical test in the style of dudect on 22 secret-dependent operations, ahead-of-time build, Apple M2 Max. HMAC-SHA-384 with a secret key and HKDF-SHA-384 with a secret input joined the 20 earlier ones for 1.2.0, with three runs on 2026-12-06 and \|t\| at most 1.3 | No difference found on that machine. Key generation varies with the seed by design, see R-14. On Linux x64 runners PEM decoding of a private key was flagged with the Base64 decoder of 1.0.0 and once in 35 measurements with the one of 1.1.0, and again on an Intel Xeon 8370C on 2026-12-06, see R-15 and [Timing measurement](#timing-measurement) |
| Self-test | `CnsaSelfTest.run()` gives a known answer to every algorithm on the device. Eight defects were planted in the library one at a time, among them a wrong hash constant, a tag that is not checked, no implicit rejection, a verification that accepts anything and a signing loop that keeps a rejected attempt. For 1.2.0 two more were planted in HMAC and HKDF: a wrong outer pad, and a block counter that skips a value | All ten reported by the self-test. The counter defect went unnoticed until the known answer was made two blocks long |
| Line coverage | `lib/` | 99.8% |

Wycheproof found no defect in the library. Two of its groups made our test
fail at first because the test assumed every group carries a public key.
The test was wrong, not the code under test.

## Fuzzing

[`test/fuzz/decoder_fuzz_test.dart`](../test/fuzz/decoder_fuzz_test.dart)
starts from valid inputs, damages them and feeds them to every function
that decodes data from outside: the DER reader, the PEM and Base64 codecs,
the eight key file decoders, the import of raw ML-KEM and ML-DSA keys,
encapsulation, decapsulation, signing, both signature verifiers,
`Aes256Gcm.open` and `Aes256Gcm.openMessage`.

The damage comes from a random generator with a fixed seed, so a failing
round can be replayed. Bytes are flipped, replaced, cut, repeated, inserted
and removed. DER is also edited as a tree, with the lengths recomputed, so
the damage reaches nested fields. The hint section of ML-DSA signatures and
the type codes of LMS public keys have generators of their own, because
random damage rarely gets past their first checks.

A decoder passes when it does one of two things: returns, or throws the
exception its documentation names. The tests also check what was accepted:

- A DER key file that is accepted must be byte for byte the encoding this
  package writes for the key it returned.
- Base64 text that is accepted must be what the encoder writes for the
  bytes it returned.
- A damaged signature, ciphertext or AES-GCM message is never accepted.
- A damaged raw private key is accepted only when the damage is in the one
  field no check can cover: the implicit rejection value of ML-KEM or the
  signing seed of ML-DSA.
- For encapsulation keys, decapsulation keys, signing keys and LMS public
  keys, the test decides independently of the library whether the input
  should be accepted, and the two must agree.

Result: no defect. The default run is about 40,000 inputs on the Dart VM,
JavaScript and WebAssembly. Two longer runs on the Dart VM on 2026-12-03,
of 1.5 million and 1.6 million inputs, also passed.

To see whether the fuzzer finds defects when they exist, 25 checks were
removed from the decoders by hand, one at a time, and the default run was
repeated each time. It failed for 24 of them. Seven of those escaped
earlier versions of the tests, which is why the tree edits, the generators
and the independent checks above exist. The one it still misses is the bound on the
leaf number of an LMS signature. With that check removed, a signature with
a leaf number outside the tree is still reported as invalid, because the
walk to the root uses node numbers the signer never used. We found no input
for which that check changes the result. This exercise was manual and is
not repeated in CI.

Limits:

- The generator is not guided by coverage. It finds what random and
  structured damage of valid inputs can reach, which is less than a
  coverage-guided fuzzer explores.
- Dart is memory safe, so the tests look for wrong exceptions and wrong
  acceptances. They say nothing about timing.
- The audit command reads source files, `pubspec.yaml` and, with
  `--inventory`, key files. Its key file reader gets 4000 damaged keys in
  its tests, half of them OpenSSH keys. The rest is not fuzzed. For what its inventory misses, see
  R-16.

## Risk register

Severity describes the impact if the risk is exploited in a deployment where
it applies.

| ID | Risk | Severity | Status |
| --- | --- | --- | --- |
| R-01 | Division by q on secret values | High | Fixed in 0.1.1 |
| R-02 | Table lookups indexed by secrets in AES and GHASH | Medium | Fixed in 0.2.0 |
| R-03 | No constant-time guarantee from the Dart runtime | Medium | Accepted, measured on one machine. The ML-KEM reduction went over the threshold in 8 of 10 runs for 1.5.0, open |
| R-04 | Key material cannot be erased from memory | Medium | Accepted, documented |
| R-05 | No independent review | High | Open |
| R-06 | Nonce reuse in AES-GCM by the caller | High | Mitigated by API and documentation |
| R-07 | Weak platform random number generator | High | Accepted, documented |
| R-08 | Fault injection during signing | Low | Mitigated |
| R-09 | Compromise of the release pipeline | High | Mitigated |
| R-10 | Single maintainer | Medium | Open |
| R-11 | Private key files are not encrypted | Medium | Accepted, documented |
| R-12 | Misuse of LMS outside this package | Medium | Mitigated by scope |
| R-13 | Not tested on physical phones | Low | Open |
| R-14 | Key generation time depends on the seed | Low | Open, follows the standards |
| R-15 | PEM decoding and encoding of a private key took a time that depended on the key on x64 | Low | Open, mechanism not identified |
| R-16 | The inventory of the audit command sees names in the source and key files only | Medium | Open, documented. The advisory was read for 1.2.0. OpenSSH configuration since 1.4.0, TLS server configuration since 1.5.0 |
| R-17 | GHASH multiplication took a time that depended on the block on AMD EPYC processors | Low | Mitigated in 1.2.0, still measured |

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

What this does not show: the fix is at the source level. The timing check
of 0.2.0 measures the reductions on one processor, including the double
precision multiplication in ML-DSA, and finds no difference. Other
processors have not been measured, so R-03 still applies.

### R-02 Table lookups indexed by secrets in AES and GHASH

Versions up to 0.1.1 looked up the AES S-box with indices derived from the
key and the data, and GHASH used a table derived from the hash subkey. Table
lookups can leak through the processor cache to an attacker who shares the
machine.

Fixed in 0.2.0.

- `lib/src/internal/aes256.dart` is bit-sliced. The state is eight 32-bit
  words, one per bit position, and the S-box is a fixed sequence of AND, XOR
  and shift operations. Two blocks are processed at a time.
- `lib/src/internal/ghash.dart` computes the carry-less product without a
  table, with Karatsuba's method. Up to 1.1.3 the word products used
  integer multiplications and masks. From 1.2.0 they use shifts and masks,
  see R-17.
- Base64 for PEM private keys is computed with arithmetic for the same
  reason.

Evidence: the AES-256-GCM vectors, the Wycheproof cases and the OpenSSL
comparison pass unchanged. The timing check finds no difference between
all-zero and random inputs for AES encryption, AES key expansion and GHASH.

Cost: sealing 1 MiB took 41 ms on the machine of the README with 0.2.0,
and takes 56 ms since 1.2.0 (R-17). A native library with hardware AES is
several hundred times faster.

### R-03 No constant-time guarantee from the Dart runtime

Even with R-01 and R-02 fixed, the compiler, the garbage collector and the
JavaScript engines on the web can introduce timing differences that the
source code does not show. The package compares authentication tags and
selects the ML-KEM rejection secret without branching on secrets. That is
best effort.

Since 0.2.0 the timing is measured. See the next section for the results and
their limits. The measurement lowers this risk for the one configuration
that was measured. It does not remove it.

### Timing measurement

`tool/timing_check.dart` follows the method of dudect (Reparaz, Balasch and
Verbauwhede, 2016). Each case times one operation on two classes of input
that differ only in secret data. The classes are interleaved at random, the
slowest 5% of the measurements are dropped, and Welch's t-test compares the
means. A case is flagged at |t| of 4.5 or more.

Results of three consecutive runs on 2026-12-03, ahead-of-time build, Dart
3.12.0, Apple M2 Max, macOS 27.2.1, with the tool as it is after 1.0.0. The
column shows the largest |t| of the three runs. The ten runs for 1.3.0 and
1.4.0 are under [Ten runs for 1.3.0](#ten-runs-for-130) and
[Ten runs for 1.4.0](#ten-runs-for-140), and those for 1.5.0 under
[Ten runs for 1.5.0](#ten-runs-for-150).

| Case | Classes | Largest \|t\| | Verdict |
| --- | --- | --- | --- |
| ML-KEM-1024 decapsulate | valid ciphertext against tampered ciphertext | 1.49 | No difference found |
| ML-KEM-1024 decryption with the secret key | one fixed key against random keys | 1.69 | No difference found |
| ML-KEM-1024 encapsulate | one fixed public key against random public keys | 22.44 | Public data, for information |
| ML-KEM-1024 encryption with a secret noise seed | one fixed seed against random seeds | 0.82 | No difference found |
| ML-KEM-1024 encryption of a secret message | all-zero message against random messages | 2.48 | No difference found |
| ML-KEM-1024 key generation | one fixed seed against random seeds | 1.37 | Public data, for information |
| ML-KEM reduction modulo q | all zero against random | 1.33 | No difference found |
| ML-KEM forward NTT | small coefficients against uniform coefficients | 3.02 | No difference found |
| ML-DSA reduction modulo q | all zero against random products | 0.61 | No difference found |
| ML-DSA high and low bits | all zero against random residues | 2.61 | No difference found |
| ML-DSA forward NTT | small coefficients against uniform coefficients | 1.60 | No difference found |
| ML-DSA-87 public key from the secret vectors | one fixed key against random keys | 0.73 | No difference found |
| ML-DSA-87 signing attempt, secret key | one fixed key against random keys | 1.41 | No difference found |
| ML-DSA-87 signing attempt, secret mask | one fixed message and randomizer against random messages and randomizers | 0.86 | No difference found |
| ML-DSA-87 sampling of the secret vectors | one fixed seed against random seeds | 72.60 | Rejection loop of the standard, for information |
| ML-DSA-87 key generation | one fixed seed against random seeds | 12.54 | Rejection loop of the standard, for information |
| SHA-512 hashing | all-zero data against random data | 0.93 | No difference found |
| SHAKE256 hashing | all-zero data against random data | 0.81 | No difference found |
| PEM decoding of a private key | all-zero key against random keys | 0.54 | No difference found |
| PEM encoding of a private key | all-zero key against random keys | 1.04 | No difference found |
| AES-256 encryption | all-zero blocks against random blocks | 0.88 | No difference found |
| AES-256 key expansion | all-zero key against random keys | 3.12 | No difference found |
| GHASH multiplication | all-zero block against random blocks | 0.79 | No difference found |
| Constant-time comparison | first byte differs against last byte differs | 2.39 | No difference found |
| Constant-time comparison, accepted or rejected | equal against first byte differs | 9.63 | Public data, for information |
| Control: comparison with early exit | first byte differs against last byte differs | 5062.54 | Flagged, as it must be |

The 20 cases that count hold the public input fixed and vary only the
secret. All of them stayed below 4.5 in the three runs. The tool of 0.2.0
and 1.0.0 had 11 of them. The nine new ones are the two encryption cases
of ML-KEM, the public key and the two signing attempts of ML-DSA, the two
hash functions and the two directions of PEM.

How the new cases isolate the secret:

- The ML-KEM encryption cases keep one public key and change the seed of
  the noise or the message. Key generation samples its secret and its
  noise with the same code.
- The ML-DSA cases use private keys that share one matrix seed, so the
  matrix costs the same in both classes. They are real keys with that seed
  overwritten. They no longer match their public keys, which the measured
  code does not depend on.
- A signing attempt is one pass of the rejection loop, from the mask to the
  encoded signature. Every timed call uses a randomizer for which the first
  attempt is accepted, found beforehand, so the loop runs exactly once.

What this does not show:

- The table is one processor, one operating system and one compiler. CI
  runs the same check on shared Linux x64 runners as an informational job,
  with Dart 3.14.2. With the tool of 0.2.0 and 1.0.0 it flagged the control
  and none of the 11 secret-dependent cases in nine runs. With the 20 cases
  it does not agree with the table: PEM decoding of a private key was
  flagged in 7 runs out of 10. Version 1.1.0 changed the Base64 decoder
  for that reason. The encoder of 1.1.1 was flagged on AMD processors and
  1.1.2 returns it to the code of 1.1.0. R-15 has the runs. A flagged case
  there shows as a warning and does not fail the build.
  No run under the JIT, in a browser or on a phone.
- ML-DSA-87 signing as a whole. The rejection loop of FIPS 204 runs a
  different number of times for each signature by design, and this method
  cannot separate that from a leak. One attempt of the loop is covered, and
  so are the reduction, the NTT and the rounding functions it is built
  from. A rejected attempt, which stops early, is not measured on its own.
- Key generation as a whole. Both standards expand the public matrix by
  rejection sampling, and FIPS 204 also samples the secret vectors that
  way, so the time depends on the seed by design. See R-14. The parts that
  handle the secret after sampling are covered.
- The DER reader and SHA-384 have no case. SHA-384 runs the code of SHA-512
  with other constants.
- Power and electromagnetic side channels are out of scope.

One observation is worth recording. The outcome of a comparison, accepted
or rejected, shows in the timing: about 8% over 1024 comparisons of 64
bytes, roughly 4 ns per call. The outcome is public, since the caller gets
an exception or a result, so this is not a finding against the library. The
loop that accumulates the difference shows no dependence on the data when it
is measured alone. The first version of this case compared an accepted tag
with a rejected one and passed with |t| of 1.4. After LMS and the key codecs
were added to the package it was flagged with |t| above 80, although the
comparison function had not changed. We believe the compiler arranged the
code around the call differently, but we have no evidence for that and the
cause is not identified. The case now compares two rejected tags that differ
in the position of the wrong byte, which is the property a forgery attack
needs, and reports the public outcome separately. In the three runs of the
table above, with nine more cases compiled into the tool, the same public
outcome measured |t| of 2.5, 6.1 and 9.6: one more sign that this effect
depends on the build and not on the comparison function.

#### Ten runs for 1.3.0

On 2026-12-06 the tool of 1.3.0 ran ten times on the same machine, with
the same compiler. The code it measures is the code of 1.2.0: 1.3.0
changes the audit command and the timing tool, which now also holds
copies of two rejected GHASH versions (R-17). Four cases went over 4.5 at
least once.

| Case | Runs over 4.5 | Largest \|t\| | Difference in that run |
| --- | --- | --- | --- |
| Constant-time comparison | 5 of 10 | 11.51 | 0.013% |
| ML-KEM-1024 decryption with the secret key | 1 of 10 | 4.93 | 0.020% |
| ML-DSA forward NTT | 1 of 10 | 4.90 | -0.012% |
| ML-DSA high and low bits | 1 of 10 | 4.89 | 0.036% |

The other 18 cases stayed under 4.5 in all ten runs. The tool of 1.2.0,
built from its tag, ran seven times in the same session, four of them
alternated with the tool of 1.3.0. It went over 4.5 once, on the
constant-time comparison, with |t| of 6.04, in the same pair of runs in
which the tool of 1.3.0 measured 11.51. In the 38 CI jobs of the same day,
on Linux x64 runners, the comparison never went above |t| of 2.63. Other
programs were open on the machine, with a load average between 1.2 and
2.8.

Why the comparison goes over the threshold on this machine and did not on
2026-12-03 is not known. Both tools measured it with the same code, so the
change between 1.2.0 and 1.3.0 is not a likely cause, but that is a
reading of seven and ten runs, not a result.

#### Ten runs for 1.4.0

On 2026-12-07, between 04:02 and 04:21, the tool of 1.4.0 ran ten times
on the same machine, with the same compiler. The tool and the code it
measures are those of 1.3.0: 1.4.0 changes the audit command and the
minimum SDK. Other programs were open, Discord among them, with a load
average between 1.4 and 2.2. One case went over 4.5.

| Case | Runs over 4.5 | Largest \|t\| | Difference in that run |
| --- | --- | --- | --- |
| ML-KEM reduction modulo q | 1 of 10 | 20.49 | -0.067% |

That was the first run. In the other nine the case stayed under |t| of
2.3. The other 21 cases stayed under 4.5 in all ten runs. The
constant-time comparison, over 4.5 in five of the ten runs for 1.3.0,
went no higher than 2.13. Why a case goes over the threshold in one
session and not in another is not known.

#### Ten runs for 1.5.0

On 2026-12-11, between 04:59 and 05:19, the tool of 1.5.0 ran ten times
on the same machine, with the same compiler, right after one benchmark
run. The tool and the code it measures are those of 1.4.0: 1.5.0 changes
the audit command only. Other programs were open, with a load average
between 1.3 and 1.9. Two cases went over 4.5.

| Case | Runs over 4.5 | Values of t in those runs | Difference |
| --- | --- | --- | --- |
| ML-KEM reduction modulo q | 8 of 10 | -6.61, -21.85, -5.76, -19.94, -11.08, -23.65, -6.67, -7.43 | -0.058% to -0.131% |
| ML-DSA high and low bits | 1 of 10 | 4.80 | 0.039% |

The other two runs of the reduction gave -4.05 and -3.48. All ten values
are negative: the all-zero class was faster every time. The other 20
cases stayed under 3.39 in all ten runs. The control was far above the
threshold in every run.

- The reduction now goes over the threshold in most runs of one session,
  where it went over in 1 of 10 for 1.4.0 and in none of the three runs
  for 1.2.0. Its code has not changed since 1.2.0. The package `purepq`
  has the same code for this reduction, and measured it on the same
  machine the same morning: two of six runs over the threshold, each with
  a difference of 0.042%.
- We believe there is a small systematic difference in this measurement,
  of the order of 0.1%. Its cause is not identified. The reduction has no
  branch, no division and no table. The difference may come from the
  function, from the loop of the test or from the processor. These are
  hypotheses. None has been tested.
- The cases that use the reduction inside the real operations
  (decapsulation, decryption and encryption) stayed under 3.39 in every
  run.

This is an open finding. Until its cause is known, treat ML-KEM reduction
modulo q as not shown to be free of timing variation on this machine. The
chart in the README shows all ten runs of 1.5.0.

### R-04 Key material cannot be erased from memory

Dart has no way to guarantee that a buffer is wiped. Keys may be copied by
the garbage collector and stay in memory after use.

### R-05 No independent review

Nobody outside the project has reviewed the code. Passing test vectors shows
that the output is correct. It says nothing about side channels or misuse
resistance.

### R-06 Nonce reuse in AES-GCM by the caller

Reusing a nonce with the same key breaks GCM. `Aes256Gcm.sealMessage`
generates a random nonce for every message and stores it with the
ciphertext, so a caller who uses it never handles a nonce. `Aes256Gcm.seal`
still takes the nonce as a required named argument, for protocols that
define their own. The limit of 2^32 messages per key for random nonces is
documented. The package does not track nonces or count messages for the
caller.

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
Releases need a manual approval in GitHub, so a second maintainer would also
remove a single point of failure there.

### R-11 Private key files are not encrypted

`privateKeyToPem` and `privateKeyToDer` write PKCS #8 in the clear, and
encrypted PKCS #8 is not read. A caller who stores such a file must protect
it with the platform key store or with file permissions. The documentation
of every method that returns private key material says so.

### R-12 Misuse of LMS outside this package

LMS is only safe when no one-time key signs twice. This package verifies
and does not sign, so it cannot cause that failure. It also cannot detect
it: a signature made with a reused key verifies like any other.

Only single-tree LMS is verified. Secondary sources (wolfSSL, Entrust) state
that CNSA 2.0 does not allow the multi-tree variant HSS. We did not find
that statement in the NSA documents we read, so the scope here follows
those sources and is marked as unconfirmed.

### R-13 Not tested on physical phones

The Flutter self-test passes on an iOS simulator and an Android emulator, in
debug builds. A simulator runs the same Dart code as a phone but not on the
same processor, and a debug build is not compiled like a release build. A
release build on physical iOS and Android hardware has not been run.

### R-14 Key generation time depends on the seed

FIPS 203 and FIPS 204 expand the public matrix by rejection sampling: they
draw candidates from a hash stream and keep those below the modulus. The
matrix is public, so its timing reveals nothing that the public key does
not. This shows in the measurement of encapsulation.

FIPS 204 also samples the secret vectors `s1` and `s2` by rejection
(algorithm 31). A half byte with the value 15 is discarded, and a
polynomial that runs out of candidates asks the hash for another block.
The time therefore depends on how many candidates were discarded, which is
a property of the secret seed. The timing check sees it clearly: |t| of 33
to 73 for the sampling alone, a difference of 3% to 7% between one seed
and the average, and |t| up to 12.5 for key generation as a whole.

This package follows the standard here, because the keys must be the ones
the standard defines for a seed.

What the time reveals is a count of discarded candidates. The coefficients
that were kept come from the other half bytes of the stream. Our reasoning
is that the count says nothing about their values, since the half bytes of
a hash stream are independent of each other. That is an argument of ours
and not a published result. We looked for a source that evaluates this
timing for ML-DSA key generation and did not find one, which does not mean
none exists.

A possible hardening, not implemented: always read two blocks per
polynomial and process every half byte without branching. The output would
be the same. The time would no longer depend on the count, except for a
seed that needs a third block, which two blocks of 544 candidates for 256
coefficients make very unlikely. It would replace a simple loop with one
that is harder to review. Whether to do it is not decided.

Key generation runs once per key, so an attacker gets one measurement per
key and not one per message.

### R-15 PEM decoding and encoding of a private key took a time that depended on the key on x64

Status: open. Version 1.1.0 has a Base64 decoder that selects with masks.
It does not show the effect on the AMD processors where the decoder of
1.0.0 does, but one run on an Intel Xeon 8370C flagged it. Version 1.1.1
changed the Base64 encoder to masks as well, and on AMD processors that
encoder was flagged in every run. Version 1.1.2 returns the encoder to the
code of 1.1.0. What the processor does differently is not identified.

#### What the timing check found

The timing check compares decoding the PEM text of an all-zero private key
with decoding the text of random keys. On the Apple M2 Max it finds no
difference: |t| of 0.35, 0.54, 0.10 and 1.62 in four runs.

The shared Linux x64 runners of CI gave another answer with the decoder of
1.0.0. Ten runs of the informational job on 2026-12-03 and 2026-12-04,
ahead-of-time build, Dart 3.14.2. A positive difference means the all-zero
key was slower.

| Run | Processor | Difference | t | Verdict |
| --- | --- | --- | --- | --- |
| 1 | not logged | -0.216% | -16.75 | Flagged |
| 2 | not logged | 0.012% | 0.58 | No difference found |
| 3 | not logged | -0.018% | -0.74 | No difference found |
| 4 | not logged | -0.226% | -17.41 | Flagged |
| 5 | not logged | 0.363% | 32.35 | Flagged |
| 6 | not logged | -0.216% | -16.09 | Flagged |
| 7 | AMD EPYC 7763 | 0.369% | 20.08 | Flagged |
| 8 | AMD EPYC 9V74 | -0.203% | -15.48 | Flagged |
| 9 | AMD EPYC 7763 | 0.386% | 25.48 | Flagged |
| 10 | AMD EPYC 9V45 | 0.378% | 3.40 | No difference found |

Runs 7 to 10 gave each class 32 source texts of its own. Before that the
all-zero class had one and the random class 32. We thought that difference
in memory layout could explain the flag. The result did not change, so
that explanation did not hold. PEM encoding of the same keys showed
nothing in the same ten runs, with |t| of 2.03 at most.

Two other cases were flagged once each in those ten runs. GHASH
multiplication of an all-zero block against random blocks was flagged in
run 8, and in the four runs with a negative difference its |t| is between
3.1 and 6.5, against 2.3 at most in the other six. ML-KEM forward NTT was
flagged in run 2 with |t| of 5.4 and stays below 2.2 in the other nine.

#### Where the difference was

`./timing_check --diagnose-pem` takes the case apart. Two pushes ran it on
six runners each.

- A null case with random keys in both classes was never flagged, here or
  later: 48 measurements, |t| of 1.76 at most. The method does not see a
  difference where the content is of the same kind.
- Removing the PEM armor alone showed nothing. Base64 decoding alone showed
  the difference, and a larger one than PEM decoding as a whole.
- A key of repeated 0x55 bytes was slower than random keys on the EPYC
  7763 too, by 0.30%. On the EPYC 9V74 it differed by about -0.04%.
- The sign and the size follow the processor model. The EPYC 7763 decoded
  the all-zero key slower, the EPYC 9V74 decoded it faster, the EPYC 9V45
  showed nothing.

Up to 1.0.0 the decoder found the value of a character by multiplying the
value of each range of the alphabet by 0 or 1 and adding the products. Two
other ways to write the same mapping were measured next to it. One that
corrects a running offset with shifts and additions was flagged on both
processors as well, by less: 0.23% to 0.32% on the EPYC 7763 and -0.08%
on the EPYC 9V74. One that builds a mask of 0xff or 0 for each range and
selects with AND and OR was not flagged on any of the six runners.

#### What changed in 1.1.0

`base64Decode` selects with masks. Its results are the same for every
input, and the Base64, PEM, key codec, fuzz and OpenSSL tests pass
unchanged.

Two more places multiplied a secret-dependent 0 or 1 by a constant: the
Base64 encoder, and the choice between the shared secret and the
rejection value in ML-KEM decapsulation. Neither was ever flagged. They
were changed the same way as a precaution after 1.1.0, and that change is
released in 1.1.1. For the encoder it was a mistake, described in
[The encoder of 1.1.1](#the-encoder-of-111) below, and 1.1.2 undoes it.
The choice in decapsulation keeps its masks. It was not flagged in the
eight runs of that section.

Four functions of the field arithmetic did the same, multiplying the bit
that decides a conditional subtraction by q: `kemNormalize` in ML-KEM, and
`_subtractQOnce`, `dsaCentered` and `dsaMagnitude` in ML-DSA. They run on
secret coefficients in every key generation, encapsulation, decapsulation
and signature. None was ever flagged. Version 1.1.2 selects with masks in
all four, as a precaution. `test/field_arithmetic_test.dart` compares
`kemNormalize`, `dsaCentered` and `dsaMagnitude` with their definitions
on their whole domains, and `_subtractQOnce` through `dsaNormalize` and
`dsaFromSigned`. It passes unchanged.

#### Measurements after the change

Five pushes on 2026-12-04 ran the diagnosis on six runners each. It
measures Base64 decoding of the package and, in the same process, a copy
of the decoder of 1.0.0. That gives 30 measurements on six processor
models.

| Processor | Runs | Decoder of 1.0.0 flagged | Its difference when flagged | Decoder with masks, largest \|t\| |
| --- | --- | --- | --- | --- |
| AMD EPYC 7763 | 8 | 6 | 0.53% to 0.56% in five runs, -0.70% in one | 1.88 |
| AMD EPYC 9V74 | 12 | 11 | -0.29% to -0.35% | 1.59 in eleven runs, 8.64 in one |
| AMD EPYC 9V45 | 5 | 0 | | 1.27 |
| Intel Xeon Platinum 8370C | 2 | 2 | 0.20% and 0.24% | 2.13 |
| Intel Xeon Platinum 8573C | 1 | 0 | | 0.67 |
| Intel Xeon 6975P-C | 2 | 0 | | 0.75 |

PEM decoding with the new decoder, in the same 30 measurements, has |t| of
3.42 at most in 29 of them.

Two measurements of the new decoder were flagged, and they are reported
here as they are:

- On one EPYC 9V74 runner Base64 decoding had t of 8.64 with a difference
  of 1.445%. On the same runner and in the same process PEM decoding,
  which calls the same function, had t of 0.30, and the decoder of 1.0.0
  was not flagged either, the only time in twelve runs on that model.
  Three of the EPYC 7763 runs show the same kind of picture for the old
  decoder: a difference of -0.44% to -0.70% with |t| of 4.51 at most,
  where the other five have about 0.55% with t above 34. That looks like
  a disturbed run on a shared machine, which is a reading and not a
  finding.
- On one Xeon 8370C runner PEM decoding had t of 5.04 with a difference of
  0.079%, while Base64 decoding had t of 2.13. The other run on that model
  had t of 1.76. Two runs on that model are too few to say more.

Neither flag repeated. We do not know whether they are the noise of a
shared machine or a smaller dependence that is still there, so the risk
stays open.

The informational job itself ran the PEM decoding case five times after
the change, twice on an EPYC 9V74: t of -0.76, 0.57, 0.35, -0.23 and
-0.26.

#### The encoder of 1.1.1

Version 1.1.1 selected with masks in the Base64 encoder too. After that
change the informational job flagged PEM encoding of a private key, and
we did not look at the job before the release. The diagnosis then
measured, in the same process, the encoder of the package, which had
masks, and a copy of the encoder of 1.1.0, which multiplies. The timing
job of one push ran eight times on 2026-12-05. A negative difference
means the all-zero key was faster.

| Processor | Runs | Encoder with masks (1.1.1) | Encoder with multiplications (1.1.0) | PEM encoding |
| --- | --- | --- | --- | --- |
| AMD EPYC 9V74 | 1 | Flagged: t -87.01, -1.645% | t 2.02 | Flagged: -1.46% and -1.52% |
| AMD EPYC 7763 | 3 | Flagged in 3: t -22.12 to -26.25, about -0.43% | \|t\| of 0.85 at most | Flagged in 3: -0.34% to -0.40% |
| Intel Xeon 6975P-C | 2 | \|t\| of 1.38 at most | \|t\| of 0.75 at most | Not flagged |
| Intel Xeon 6973P-C | 1 | t 1.88 | t -1.08 | Not flagged |
| Intel Xeon Platinum 8370C | 1 | t 0.15 | t -0.50 | Not flagged |

The PEM encoding column covers both cases that encode, the one of the
informational table and the one of the diagnosis. The null case of PEM
encoding, random keys in both classes, had |t| of 1.83 at most in all
eight runs.

On the AMD processors the encoder with masks was flagged in four runs out
of four and the one with multiplications in none. This is the opposite of
the decoder, where masks removed the effect on the same two AMD models.
Neither way of writing the selection is safe on its own, then, and we
cannot predict which one a processor will treat differently. Version 1.1.2
returns the encoder to the code of 1.1.0, the one that was not flagged,
and the diagnosis keeps a copy of the encoder of 1.1.1 to go on comparing
the two. The compiled code of both encoders is described in the next
section.

The same eight runs measured the decoders. The decoder of 1.0.0 was
flagged in all four AMD runs, as before. The decoder of the package was
not flagged on AMD. On the Intel Xeon Platinum 8370C it was: Base64
decoding with t of -40.58 and a difference of -2.277%, PEM decoding of a
private key with t of -44.38 and -1.792%. On that runner the decoder of
1.0.0 was flagged too, by less (t of -5.31, -0.166%), and the null case
of PEM decoding was not (t of -1.21). This is the third run on that model
and the first with a large flag. One run cannot tell a disturbed machine
from a dependence that shows on some Xeon runners only, so the decoder
with masks is not shown to be free of the effect everywhere.

No other case of the timing check was flagged in the eight runs, apart
from the control and the cases that vary by design. That includes ML-KEM
decapsulation and the field arithmetic, which selects with masks since
1.1.2.

#### Sixteen runs of 1.1.2, 2026-12-06

The timing job of one push after the release ran sixteen times, to look
for another Xeon 8370C. None of the sixteen landed on one: nine ran on an
AMD EPYC 7763, three on an EPYC 9V74, three on an Intel Xeon 6975P-C and
one on an Intel Xeon Platinum 8573C.

| Processor | Runs | Codec of the package and PEM cases, largest \|t\| | Decoder of 1.0.0 | Encoder of 1.1.1 |
| --- | --- | --- | --- | --- |
| AMD EPYC 7763 | 9 | 2.97 | Flagged in 9: t 43.51 to 56.03, 0.78% to 0.94% | Flagged in 9: t 4.59 to 9.81, 0.09% to 0.18% |
| AMD EPYC 9V74 | 3 | 2.08 | Flagged in 3: t -19.72 to -20.04, -0.31% to -0.32% | Flagged in 3: t -80.46 to -85.23, -1.56% |
| Intel Xeon 6975P-C | 3 | 2.76 | 1.17 | 1.49 |
| Intel Xeon Platinum 8573C | 1 | 2.26 | 0.91 | 0.38 |

No codec or PEM case of the package was flagged in the sixteen runs. The two copies of earlier code were flagged on every AMD
run and on no Intel run.

On the EPYC 7763 the copy of the encoder of 1.1.1 now has a positive
difference of about 0.13%. When the same code was the encoder of the
package, in the eight runs above, the difference had the other sign and
was about -0.43%. Only its place in the program changed. On the EPYC 9V74
the sign stayed the same. We read this as another sign that where the code
sits matters, and not as an explanation.

The flag of the decoder on the Xeon 8370C was then a single run. See the
next section for the run that landed on that model again.

One other case of the main check was flagged in these sixteen runs:
GHASH multiplication, in three of them. It is risk R-17, mitigated in
1.2.0.

#### What the compiled code shows

CI printed the x64 machine code of both decoders, built ahead of time with
Dart 3.14.2. The function that maps a character has no jump that depends
on the character in either version: its only conditional jump is the
stack check. The loops around it jump on positions and lengths. Both
versions call the same range test. The decoder of 1.0.0 then uses five
64-bit `imul` instructions. The new one has none: it combines the masks
with `and`, `or`, `xor`, `shl` and `sub`.

The encoders were compiled on 2026-12-06 with Dart 3.12, ahead of time
for Linux x64 from a Mac, and disassembled with `objdump`. That is not the
compiler of CI, so the code CI measured may differ in detail.

- The encoder of 1.1.0 and 1.1.2 has the mapping of a character inlined.
  For each character it shifts the four range tests to 0 or 1 and
  multiplies each by its constant with `imul`: four per character, sixteen
  per group of three bytes.
- The encoder of 1.1.1 does not inline its mask function. For each
  character it calls it four times, and each call computes the mask with
  `add`, `sub`, `sar`, `shl` and `sub`. The caller combines the results
  with `and`. It has no multiplication on a character.
- The copy of the encoder of 1.1.1 in the timing tool compiles to the same
  instructions as the encoder of the tag v1.1.1, apart from addresses, so
  the diagnosis measures the code that was released.
- Neither has a conditional jump that depends on a character. Their
  conditional jumps are the loop condition, bounds checks on positions,
  stack checks, an overflow check on the output length and the tests of
  how many bytes remain in the last group, which depend on the length.

So the encoder that multiplies by 0 or 1 is the one that was not flagged on
AMD, while the decoder of 1.0.0, which also multiplies by 0 or 1, was
flagged on the same processors. A multiplication on its own does not
explain both results. Neither do the calls of the 1.1.1 encoder, as far as
we can tell, since they run the same instructions for every key.

#### A second Xeon 8370C, 2026-12-06

The second run of the daily timing workflow, on the commit that changed
GHASH for 1.2.0, gave one of its four jobs an Intel Xeon Platinum 8370C.
Dart 3.14.2, ahead-of-time build, one run of each mode:

| Case | Classes | t | Difference | Verdict |
| --- | --- | --- | --- | --- |
| PEM decoding of a private key, main check | all-zero key against random keys | -13.25 | -0.483% | Flagged |
| PEM decoding, diagnosis | all-zero key against random keys | -12.78 | -0.445% | Flagged |
| PEM decoding, null case | random keys against other random keys | 0.02 | 0.001% | Not flagged |
| Base64 decoding of the package | all-zero key against random keys | -2.54 | -0.192% | Not flagged |
| Base64 decoding of 1.0.0 | all-zero key against random keys | -1.68 | -0.075% | Not flagged |
| PEM encoding of a private key, main check | all-zero key against random keys | -0.20 | -0.011% | Not flagged |

PEM decoding was flagged twice in that job, in two processes, while the
null case was not. So on this runner its time depended on the key. The
Base64 decoder alone was not flagged in the same process. Its |t| of 2.54
is below the threshold and is not evidence that it is clean. If the
difference is real and outside the decoder, it lies in the steps before
it: the check of the armor, the removal of the line breaks and the string
they build. That is a hypothesis. The earlier flag on this model, t of
5.04, had the other sign and a sixth of the size, so the two runs do not
describe the same effect with any confidence.

For 1.2.0 the diagnosis times those steps alone as well, in the case
`PEM armor and line breaks`, so that the next run on this model can tell
them apart from the decoder. The code of PEM decoding in the package is
the same in 1.2.0.

#### What is not known

- The mechanism. The multiplications are the difference we can see in the
  compiled code, and replacing them removed the effect in the
  measurements. That does not make them the cause. Two results speak
  against a simple story: the variant with shifts and additions has no
  multiplication in its source and was flagged too, and a copy of the
  multiplying decoder that received the mapping as a function argument
  was flagged on the EPYC 9V74 and not on the EPYC 7763. We found no
  vendor document or study that says the time of `imul` depends on its
  operands on these processors, and we did not measure the instruction on
  its own. What the measurements support is narrower: the decoder with
  masks does not show the effect on the AMD models where the decoder of
  1.0.0 does, and the encoder with masks shows it there while the encoder
  with multiplications does not.
- Whether two real keys could be told apart with the decoder of 1.0.0. The
  test compares one extreme key with random ones. It says the time
  depended on the content. It does not say how much one random key differs
  from another.
- Other processors. Nothing was measured on Arm servers, in a browser or on
  a phone. The Apple M2 Max never showed the effect.
- What depends on the key on the Xeon 8370C. PEM decoding was flagged in
  two of four runs on that model, with opposite signs. In the second, the
  Base64 decoder alone was not flagged. Which step of decoding is
  responsible is not known.

Decoding happens when a key file is loaded, and encoding when one is
saved, once each time. An attacker needs to time that on the machine
that handles the key. The severity is our assessment.

What keeps watching it: the informational timing job runs the PEM
decoding and encoding cases on every push, and a second step runs the
diagnosis. Each run shows the decoder of the package next to the one of
1.0.0, and the encoder of the package next to the one of 1.1.1, on the
processor it landed on. A flag in that job is a warning and does not fail
the build, so it has to be read before each release. We did not do that
for 1.1.1.

Since 2026-12-06 a scheduled workflow, `.github/workflows/timing.yml`, also
runs the timing check and both diagnoses every day on four runners at once.
A push cannot choose the processor model of its runner. Sampling every
day gives the Xeon 8370C, and other models, a chance to come up again. Its
second run came from that workflow on the day it was added.

### R-16 The inventory of the audit command sees names in the source and key files only

`dart run cnsa:audit --inventory` and the rules `other-curve`, `eddsa`,
`dsa`, `dh-short-group`, `rsa-short-key` and `pairing` exist for the first
action of the NSA advisory "Immediate Actions to Push Toward Post-Quantum"
(PP-26-4956, version 1.0, December 2026): an inventory of where
cryptography is used. A team that takes the result for a complete
inventory can leave a weak algorithm in place.

The source, resolved for 1.2.0. Up to 1.1.3 the rules rested on passages
of the advisory quoted in
[What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/),
a secondary source, because we had not read the advisory. On 2026-12-06 we
read it: a PDF of seven pages with the SHA-256 digest
`5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`. The
quoted passages match its text, and no rule changed. Three things the
secondary source did not give are now in the README:

- action 2 gives IKE groups 22 to 24 as deprecated Diffie-Hellman groups.
  `dh-short-group` already reported them;
- the appendix repeats the CNSA 1.0 minimums of RFC 9151: P-384 for ECDH
  and ECDSA, and 3072 bits for RSA and Diffie-Hellman;
- the advisory gives no reason for its list of algorithms. The weaknesses
  the secondary source infers are its author's reading.

One difference stays by choice. Action 1 accepts P-384 and P-521, and the
CNSA 1.0 table of the appendix lists P-384 only. The `other-curve` rule
follows action 1.

The method, still open. The advisory asks for an inventory of systems:
TLS, IPsec, SSH, PKI and certificates, code signing, Wi-Fi and identity
credentials. The audit reads one code base: names in Dart source, package
names in `pubspec.yaml` and, with `--inventory`, certificates and key
files. It does not see:

- what a server or a library negotiates at run time, which is where most
  of the systems in that list choose their algorithms;
- encrypted PKCS #8 private keys, PKCS #12 files, and key files whose
  name is not one the audit reads. OpenSSH keys are read since 1.3.0,
  the algorithm lists of OpenSSH configuration files since 1.4.0, and the
  TLS groups and signature schemes of nginx, Apache httpd, HAProxy and
  OpenSSL since 1.5.0, but not the defaults that apply when a file lists
  nothing, the cipher suites of TLS, nor the configuration of IPsec;
- native code, platform channels and the packages that dependencies bring
  in;
- an RSA key size in the source that is not on the line that names RSA;
- DSA written as `Dsa` or `dsa`, which ML-DSA code also writes;
- anything on a line silenced with an ignore comment.

It can also report a name that is not cryptography. We ran the six rules
over the Flutter framework (694 files) and a local package cache (487
package versions, 29,645 Dart files). The first version of the `dsa` rule reported
Windows error constants about directory servers and file names in this
package's own tests, and the `eddsa` rule reported the middle of a
checksum. Both were narrowed, and the second run reported nothing in
either code base. Those code bases hold little cryptography, so the run
says something about false alarms and nothing about misses.

The CycloneDX output of `--format=cyclonedx` holds the same inventory and
has the same limits. A sample of it was checked against the CycloneDX 1.6
JSON schema with a validator of our own, not with the CycloneDX tools.

Next step: none planned in the package. What runs is out of reach of a
source scanner, and the README says so where it introduces the audit.

### R-17 GHASH multiplication took a time that depended on the block on AMD EPYC processors

Status: mitigated in 1.2.0. GHASH no longer multiplies integers, and the
timing check keeps measuring it.

#### What was seen

The timing check multiplies an all-zero block or random blocks by a random
hash subkey, 128 times per measurement. In the sixteen runs of 2026-12-06
described under R-15 it was flagged three times, all on AMD processors:

| Processor | Runs | Flagged | t of the flagged runs | Difference |
| --- | --- | --- | --- | --- |
| AMD EPYC 7763 | 9 | 2 | -12.80 and -6.70 | -0.046% and -0.032% |
| AMD EPYC 9V74 | 3 | 1 | -6.59 | -0.028% |
| Intel Xeon 6975P-C and Platinum 8573C | 4 | 0 | | |

#### The diagnosis

`./timing_check --diagnose-ghash` measures three cases of the
multiplication of 1.1.3: an all-zero block against random blocks, a null
case with two sets of random blocks, and a fixed case with one random
block, the same in every measurement, against random blocks. Next to them
it measured a candidate whose 32-bit word products are built from shifts,
masks and exclusive-or, with no integer multiplication. The candidate gave
the same product as the package on 1000 random blocks before each run.

Twelve CI runs on 2026-12-06, Dart 3.14.2, ahead-of-time build. Eight are
attempts of one CI run, four are the first run of the daily timing
workflow.
The random generator of the tool has a fixed seed, so the fixed block was
the same in all of them.

| Processor | Runs | 1.1.3, all-zero | 1.1.3, null case | 1.1.3, fixed case | Candidate, all-zero | Candidate, fixed case |
| --- | --- | --- | --- | --- | --- | --- |
| AMD EPYC 9V74 | 5 | not flagged, largest \|t\| 1.67 | not flagged, 1.48 | **flagged 5 of 5**, t 27.89 to 34.99, +0.14% to +0.18% | not flagged, 1.62 | not flagged, 1.78 |
| AMD EPYC 7763 | 4 | not flagged, 4.24 | **flagged 1 of 4**, t -4.97 | **flagged 4 of 4**, t -4.85 to -13.81, -0.05% to -0.14% | not flagged, 1.54 | not flagged, 2.51 |
| Intel Xeon 6975P-C | 3 | not flagged, 2.42 | not flagged, 0.92 | not flagged, 1.28 | not flagged, 2.16 | not flagged, 1.96 |

On the Apple M2 Max, three local runs flagged none of these cases, for
either version. The largest \|t\| was 1.54.

How we read it. On the 9V74 the fixed case is far above the threshold in
every run, while the null case is not, so the time of the multiplication
of 1.1.3 depended on the value of the block on that processor. On the
7763 the evidence is weaker: the null case reached -4.97 once, so noise
alone can come close to the smallest flags of the fixed case there. The
sign of the difference was positive on the 9V74 and negative on the 7763.
The candidate was not flagged in any of the twelve runs.

The machine code of the multiplication of 1.1.3, compiled with Dart 3.12
for x64, has 27 `imul` instructions in `_multiply32` and no jump. The
functions around it branch only on bounds checks, stack checks, the
initialization of late fields and the untagging of the subkey words,
which do not depend on the block. We have not found a documented reason
why integer multiplication would take a time that depends on its operands
on these processors, and we make no claim about the mechanism. Removing
the multiplications removed the flag, and that is as far as the evidence
goes.

#### What changed in 1.2.0

`_multiply32` in `lib/src/internal/ghash.dart` now builds the product with
a loop of 32 steps. Each bit of the subkey word selects the block word
through a mask, and the selected word is shifted into place. There is no
branch and no table on the data. The rest of GHASH is unchanged. The
AES-256-GCM vectors of NIST CAVP and Wycheproof and the OpenSSL comparison
pass on the VM, JavaScript and WebAssembly. The diagnosis keeps a copy of
the code of 1.1.3 to compare with on every run.

The second run of the daily timing workflow measured the code of 1.2.0
on four more runners: two EPYC 7763, one EPYC 9V74 and one Xeon 8370C.
None of its GHASH cases was flagged, the largest \|t\| being 2.21. The
copy of 1.1.3 in the same processes was flagged on both EPYC 7763, t
17.69 and 18.20 for the all-zero block and -7.45 and -12.12 for the fixed
block, and not on the EPYC 9V74 this time, where its largest \|t\| was
1.87.

Cost: sealing 1 MiB took 56.0 ms with 1.2.0 on the Apple M2 Max of the
README, against 39.0 ms with the code of 1.1.3 measured the same day, 44%
more.

What it would take to matter: GHASH runs on the ciphertext, the
associated data and the hash subkey, which is derived from the AES key.
The running hash it multiplies depends on the subkey. An attacker would
need to time AES-GCM on the machine that holds the key, on one of these
processors, and the difference seen was below a fifth of a percent. The
severity is our assessment.

#### Two faster versions, tried for 1.3.0 and not released

The code of 1.2.0 is about 44% slower than that of 1.1.3. Two versions
without word products were written to win the time back. Both gave the
same products as the package and passed the AES-256-GCM vectors on the VM,
JavaScript and WebAssembly, and both took about 15.5 ms to multiply 1 MiB
on the Apple M2 Max, against 25.8 ms for the code of 1.2.0. Sealing 1 MiB
would have taken about 46 ms instead of 56 ms.

- Masks from the block. 32 copies of the subkey, shifted by 0 to 31 bits,
  are made once per key, and each bit of the block selects one of them
  through a mask.
- Masks from the key. The 128 bits of the subkey become masks once per
  key, and the block is shifted up one bit at a time. Each mask selects
  the shifted block for its place in the product. The block only goes
  through shifts, AND and exclusive-or, as in 1.2.0.

They were measured on 2026-12-06 in 38 jobs of CI and of the daily timing
workflow, started by hand. The first version ran as the code of the package
and then as a copy in the diagnosis, the second as the code of the
package. The copy of 1.2.0 measured in the same processes.

| Version | Flagged | Where | Largest \|t\| elsewhere on that model |
| --- | --- | --- | --- |
| Masks from the block | 1 of 38 | AMD EPYC 9V74, fixed case, t 11.41. Its fixed case on that model in the 7 runs: 2.97, 3.89, 11.41, -0.37, 0.33, 0.98, 1.45 | 3.89 |
| Masks from the key | 1 of 25 | Intel Xeon Platinum 8370C, all-zero block, t 25.18 in the diagnosis and 12.39 in the main check of the same job, +0.67% and +0.26%. Its null case and fixed case in that job: 0.35 and -0.22 | one run on that model |
| 1.2.0, the code kept | 0 of 38 | | 2.32, on an Intel Xeon Platinum 8573C |

The processors in these jobs were AMD EPYC 7763, 9V45 and 9V74, and Intel
Xeon Platinum 8573C and 8370C, Xeon 6975P-C and Xeon 6973P-C.

How we read it. Each faster version was flagged on one model, far above
the threshold, in a job where its own null case was not. The second one
was flagged with the all-zero block, where every word of the block is
zero. Why either one depends on the data on those processors is not
known, and we make no claim about it. Both were left out, and 1.3.0
keeps the code of 1.2.0. The diagnosis keeps a copy of each to compare
with, next to the copy of 1.1.3.

What stays open: nine runs on two AMD models are a small sample. The daily
timing workflow keeps measuring both versions, and the summary of each run
names the processor.

## Reporting

See [SECURITY.md](../SECURITY.md).
