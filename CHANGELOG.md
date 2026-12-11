# Changelog

## 1.5.0

No change to the public API of the library.

Features:

- `cnsa:audit --inventory` reads the TLS settings of nginx, Apache httpd,
  HAProxy and OpenSSL: the lists of groups of key establishment
  (`ssl_ecdh_curve`, `Groups`, `Curves`, `ssl-default-bind-curves` and
  their siblings) and of signature schemes (`SignatureAlgorithms`,
  `sigalgs` and their siblings). The hybrids with ML-KEM, such as
  `SecP384r1MLKEM1024` and `X25519MLKEM768`, give one place for each of
  their two algorithms. Cipher suites and the defaults of each program are
  not read.

Documentation:

- Speed, the comparison with pointycastle and the charts are measured
  again for 1.5.0. The machine was 7% to 10% slower than for 1.4.0, and
  pointycastle slower by about as much.
- Ten runs of the timing check for 1.5.0. ML-KEM reduction modulo q went
  over the threshold in 8 of the 10, against 1 of 10 for 1.4.0, with the
  same code. It is recorded as an open finding under R-03. ML-DSA high and
  low bits went over once.

## 1.4.0

Features:

- `cnsa:audit --inventory` reads the algorithm lists of OpenSSH
  configuration files: `sshd_config`, `ssh_config` and the `.conf` files of
  their `.d` directories. Key exchanges, the hybrids of RFC 10042 among
  them, are recorded as key establishment, and host key, user key and
  certificate algorithms as signatures, each at the column of its name.

Compatibility:

- The minimum Dart SDK is now 3.10.0, and CI tests 3.10.0 next to the
  current stable SDK. Projects on Dart 3.9 keep resolving to 1.3.0.

Documentation:

- Speed, timing and the charts in the README are measured again for
  1.4.0, with ten runs of the timing check. ML-KEM reduction modulo q went
  over the threshold in 1 of the 10 runs. See "Ten runs for 1.4.0" in
  `doc/SECURITY_REVIEW.md`.
- The Flutter check expects the 26 checks of the self-test, and passes on
  the iOS simulator and the Android emulator.

## 1.3.0

Features:

- `cnsa:audit --inventory` reads OpenSSH keys: one-line public keys in
  `.pub` files, `authorized_keys` and `known_hosts`, the `SSH2 PUBLIC KEY`
  blocks of RFC 4716, and `OPENSSH PRIVATE KEY` files, also when a
  passphrase protects them. It reads `authorized_keys`, `known_hosts`,
  `id_rsa` and the other default key names, and `ssh_host_*_key`, whatever
  their ending. RSA keys come with their size, ECDSA keys with their curve.
- The inventory reads XMSS and XMSS^MT keys and certificates (RFC 9802)
  and lists them as XMSS, part of CNSA 2.0.

Fixes:

- The text report of the inventory printed `outside CNSA 2.0 ()` for an
  algorithm found only in key files. It now prints `outside CNSA 2.0`.

Tooling:

- `./timing_check --diagnose-ghash` measures two faster GHASH versions
  that were written for this release and not released, next to the code
  of 1.1.3. Each was flagged on one processor model in CI runs, an AMD
  EPYC 9V74 and an Intel Xeon Platinum 8370C, while the GHASH of 1.2.0, kept in
  1.3.0, was not flagged in any of the 38 runs (risk R-17).
- The README charts were measured and drawn again for 1.3.0. The timing
  chart shows ten local runs on an Apple M2 Max. Tag comparison went over
  the threshold in 5 of them, and the tool of 1.2.0, with the same code,
  went over it once in the same session. See "Ten runs for 1.3.0" in
  `doc/SECURITY_REVIEW.md`.

## 1.2.0

Security:

- GHASH builds its 32-bit word products from shifts, masks and XOR
  instead of integer multiplications (risk R-17). With the code of 1.1.3
  the timing check found the multiplication slower or faster for one fixed
  block than for random blocks in every run on AMD EPYC 9V74 and 7763
  runners, by 0.05% to 0.18%. The new code was not flagged in any of those
  runs. AES-256-GCM is slower for it: 56 ms instead of 39 ms to seal 1 MiB
  on an Apple M2 Max.

Features:

- `HmacSha384` and `HmacSha512`: HMAC of RFC 2104, with `mac` and a
  `verify` that accepts only a full tag and compares it in constant time.
- `HkdfSha384` and `HkdfSha512`: HKDF of RFC 5869, with `derive` and the
  separate `extract` and `expand` steps. The usual use is to turn an
  ML-KEM-1024 shared secret into AES-256-GCM keys.
- `CnsaSelfTest.run()` has a tenth check, for HMAC-SHA-384 and
  HKDF-SHA-384.
- `cnsa:audit --inventory` reads certificates and key files (`.pem`,
  `.crt`, `.cer`, `.der`, `.key`, `.pub`, `.p8`): X.509 certificates,
  SubjectPublicKeyInfo, PKCS #8 and the older RSA and EC formats. It
  records the algorithm of each key, with the RSA key size and the curve,
  and the algorithm a certificate was signed with. Key files are in the
  inventory only, so the audit without `--inventory` and its exit codes are
  unchanged.
- `cnsa:audit --format=sarif` prints the findings as a SARIF 2.1.0 log, for
  code scanning services.
- A new audit rule, `jose`, reports the JOSE names of signatures with RSA
  and ECDSA (`RS256`, `PS384`, `ES256`, `ES256K` and the others). It is a
  warning, so a project that uses those names gets more warnings than with
  1.1. The inventory lists them with their curve.

Documentation:

- The inventory rules are now checked against the NSA advisory itself
  (PP-26-4956, December 2026), not only the passages a secondary source
  quoted (risk R-16). Those passages match, and no rule changed. The
  README now cites the advisory, gives its month instead of
  2 December 2026, and adds what the secondary source left out: IKE
  groups 22 to 24 as deprecated Diffie-Hellman groups, and the CNSA 1.0
  minimums of its appendix.

Tests:

- The four HMAC and HKDF files of Wycheproof, 514 cases, copied unchanged
  from the same pinned commit as the others.
- HMAC and HKDF compared with OpenSSL for both hashes.
- Two timing cases: HMAC-SHA-384 with a secret key and HKDF-SHA-384 with a
  secret input.

Tooling:

- `./timing_check --diagnose-pem` also times the armor check and the line
  break removal of PEM decoding alone. On an Intel Xeon 8370C runner PEM
  decoding of a private key was flagged while the Base64 decoder alone was
  not (risk R-15).
- `./timing_check --diagnose-ghash` measures GHASH multiplication with a
  null case and a fixed case, next to a copy of the code of 1.1.3, for
  risk R-17.
- A workflow runs the timing check and both diagnoses every day on four
  runners and writes the tables to the run summary, for risks R-15 and
  R-17.

## 1.1.3

No change to the code of the package.

Documentation:

- Risk R-15 has the machine code of both Base64 encoders on x64, and
  sixteen more CI runs of 1.1.2. No codec or PEM case of the package was
  flagged in them. The flag of the decoder on the Intel Xeon 8370C stays open, since
  no run landed on that model again.
- New risk R-17: GHASH multiplication was flagged in three of those
  sixteen runs, all on AMD processors, with differences of a few
  hundredths of a percent. Its code has not changed since 0.2.0, and it is
  not investigated yet.

Tooling:

- The timing check writes a table of its results and the processor model
  to the summary of the CI run, with flagged cases in bold, so they show on
  the page of the run and not only in the log.
- `./timing_check --diagnose-pem` exits with 1 when a Base64 case of the
  package or a null case is flagged, and CI turns that into a warning. The
  copies of earlier code it compares with do not count.

## 1.1.2

No change to the public API.

Security:

- Four functions of the field arithmetic select with masks instead of
  multiplying a 0 or 1 by a constant: the reduction of ML-KEM
  (`kemNormalize`), the conditional subtraction of q in ML-DSA, and the
  centered value and its magnitude in ML-DSA. This is the pattern behind
  risk R-15 in the Base64 decoder. None of the four was ever flagged by the
  timing check, so this is a precaution, and the results are unchanged.
  None was flagged either in eight CI runs after the change. The package
  `purepq` already used masks in these places.
- The Base64 encoder returns to the code of 1.1.0. Version 1.1.1 made it
  select with masks, and on AMD processors the timing check then flagged
  PEM encoding of a private key: the all-zero key was encoded 0.34% to
  1.52% faster than random keys, in four runs out of four. The encoder
  with multiplications was not flagged on the same runners. We did not
  read the timing job before releasing 1.1.1. Risk R-15 has the runs, and
  the cause is still not identified.
- In one run on an Intel Xeon 8370C the same check flagged the Base64
  decoder of 1.1.0, which is unchanged, with t of -40.58. Of two earlier
  runs on that model one had a small flag on PEM decoding. R-15 has the
  numbers, and the risk stays open.
- `./timing_check --diagnose-pem` now measures the encoder of the package
  next to a copy of the encoder of 1.1.1.

## 1.1.1

No change to the public API.

Security:

- The Base64 encoder and the choice of the shared secret in ML-KEM
  decapsulation build their masks without a multiplication, as the Base64
  decoder does since 1.1.0. Neither was ever flagged by the timing check,
  so this is a precaution. Results are unchanged.
- Risk R-15 has the complete measurements of the decoder of 1.1.0. CI ran
  it next to a copy of the decoder of 1.0.0 30 times, on six processor
  models. The decoder of 1.0.0 was flagged 19 times. With the one of 1.1.0
  Base64 decoding was flagged once and PEM decoding once, on different
  runners, and neither repeated. The compiled code of both has no jump
  that depends on a character. What the processor does differently is
  still not identified, and the risk stays open.
- The informational timing job of CI now also runs
  `./timing_check --diagnose-pem`, which measures the decoder of the
  package next to the one of 1.0.0 on the processor of that run.

Documentation and tests:

- After What CNSA 2.0 is, the README has a short section on the related
  packages, `cnsa`, `purepq` and `http_pq`, and why none of them takes
  third-party code.
- `test/pubspec_test.dart` fails if `pubspec.yaml` gains a runtime
  dependency or an override, or if `lib/` or `bin/` imports another
  package.

## 1.1.0

Additions only: the public API of 1.0.0 is unchanged, and
`doc/public_api.txt` gained entries without losing any.

Added:

- `CnsaSelfTest.run()`, a self-test for the device the application runs
  on. It computes a known answer for SHA-384, SHA-512, AES-256-GCM,
  ML-KEM-1024, ML-DSA-87 and LMS verification, gives a damaged input to the
  checks that can refuse one, and checks that the secure random number
  generator returns two different values. It returns a `SelfTestReport`
  with one `SelfTestResult` for each check and never throws.
- `dart run cnsa:audit --inventory` lists the public-key algorithms a
  project names, grouped by use (key establishment, signatures, or not
  visible in the name), with the number of places and each place. It also
  lists ML-KEM-1024, ML-DSA-87, LMS and XMSS, which are not findings. In
  JSON the list is the new field `inventory`, present only with the option.
  The other fields are unchanged and `schemaVersion` stays 1.
- `dart run cnsa:audit --format=cyclonedx` prints that list as a CycloneDX
  1.6 bill of materials with one `cryptographic-asset` component for each
  algorithm (a CBOM). A sample was checked against the CycloneDX JSON
  schema with a validator of our own, not with the CycloneDX tools.
- Six audit rules for classical public-key algorithms that were outside
  CNSA 1.0 already, all warnings: `other-curve` (a named elliptic curve
  other than P-384 and P-521), `eddsa`, `dsa`, `dh-short-group` (a named
  Diffie-Hellman group below 3072 bits), `rsa-short-key` (an RSA key size
  below 3072 bits that is visible in the source) and `pairing`.
- The dependency rules know 17 more packages: 12 built around these
  algorithms and 5 general ones that sign or exchange keys.

Changed:

- The rules of 1.0.0 keep their names, severities and patterns. A new rule
  can report the same text as an older one, so `secp256r1`, `Ed25519` and
  `X25519` now give two warnings each where 1.0.0 gave one. A run that
  passed with `--fail-on=warning` can fail now if the project names DSA, a
  pairing-based scheme or one of the curves that 1.0.0 did not know, such
  as P-224.
- The new rules follow the inventory step of the NSA advisory of
  2 December 2026. We have not read the advisory: the rules rest on the
  passages quoted in a secondary source. The README says which words are
  quoted, what the author of that source infers and what this package
  decided on its own.

Security:

- `tool/timing_check.dart` now measures 20 secret-dependent operations, up
  from 11. New: ML-KEM encryption with a secret noise seed and a secret
  message, the ML-DSA public key computed from the secret vectors, one
  ML-DSA signing attempt with a secret key and with a secret mask, SHA-512,
  SHAKE256, and PEM decoding and encoding of a private key. Three runs
  found no difference in any of them.
- The same tool shows that ML-DSA key generation takes a time that depends
  on the seed, 3% to 7% in the sampling of the secret vectors. FIPS 204
  specifies that sampling as a rejection loop and the package follows it.
  Recorded as risk R-14 of the
  [risk register](doc/SECURITY_REVIEW.md), with what is and is not known
  about it. Nothing changed in the library code.
- With the Base64 decoder of 1.0.0 the timing check flags PEM decoding of
  a private key on the shared Linux x64 runners of CI: 7 runs out of 10, by
  0.2% to 0.4%, with a sign that follows the processor model. It finds
  nothing on the Apple M2 Max. A diagnosis put the difference in the
  decoder, which multiplied the value of each alphabet range by 0 or 1.
- The Base64 decoder now selects that value with masks. It returns and
  rejects the same texts as before. In five CI runs after the change, PEM
  decoding was flagged in 1 of 31 measurements and Base64 decoding alone
  in 1 of 26, on different processors. A copy of the earlier decoder was
  flagged in 16 of 26 in the same jobs. Why the multiplications take a
  time that depends on the data is not identified, and neither is the
  cause of the two flags that remain. Risk R-15 stays open.

Testing:

- The AES-256-GCM vectors of the NIST Cryptographic Algorithm Validation
  Program: 375 encryptions and 375 decryptions with a 96-bit nonce and a
  128-bit tag, of which 191 must be rejected. All pass.
  `tool/extract_cavp_gcm_vectors.dart` extracts them from
  `gcmtestvectors.zip`.

## 1.0.0

The public API is stable from this version on. `doc/public_api.txt` lists it,
and a breaking change now needs a new major version. Nothing was removed or
renamed since 0.2.0, so code written for 0.2.0 keeps working.

Decided before the freeze:

- `CnsaException` stays `sealed`. The set of failures is closed (a rejected
  key, a rejected ciphertext, a failed authentication), so callers can
  switch over all of them. A new exception type will be a major version.
- `Aes256Gcm.seal` keeps returning the ciphertext followed by the tag as one
  value, which is how RFC 5116 defines the output of an AEAD. `sealMessage`
  covers the case where the caller does not want to manage a nonce.
- The names of the audit rules, the severities and the fields of the JSON
  report are final. Later versions may add rules and fields.

Added:

- `Aes256Gcm.sealMessage` and `Aes256Gcm.openMessage`. `sealMessage` picks a
  fresh random nonce and returns the nonce, the ciphertext and the tag as
  one value, so the caller has no nonce to manage. `seal` and `open` are
  unchanged.
- `Aes256Gcm.messageOverhead`, the 28 bytes `sealMessage` adds.
- The JSON report of the audit starts with `"schemaVersion": 1`.

Fixed:

- `toString()` of the exceptions printed a meaningless class name, such as
  `minified:az`, in a minified JavaScript build. It now prints the real
  name on every platform.

Testing:

- Fuzz tests for every decoder: DER, PEM and Base64, key files, raw keys,
  ML-KEM ciphertexts, ML-DSA signatures, LMS public keys and signatures, and
  AES-GCM messages. Each run feeds about 40,000 damaged inputs from a fixed
  seed on the Dart VM, JavaScript and WebAssembly. A run of 1.6 million
  inputs found no defect.
- `doc/public_api.txt` lists the public API with full signatures, and the
  rules and JSON fields of the audit. CI fails when the source and that
  file disagree. A breaking change now needs a visible edit of the
  snapshot.

## 0.2.0

Security:

- AES-256 is now bit-sliced and GHASH multiplies without tables, so no array
  is indexed by a secret. This closes risk R-02 of the
  [risk register](doc/SECURITY_REVIEW.md). Sealing 1 MiB takes about half
  the time it took in 0.1.1 on the machine of the README.
- `tool/timing_check.dart` measures the running time of the secret-dependent
  operations with a statistical test in the style of dudect. The risk
  register has the results and their limits.

Added:

- `Lms.verify`, verification of LMS signatures for every parameter set of
  SP 800-208. Signing is not provided, on purpose.
- `MlKem1024KeyCodec` and `MlDsa87KeyCodec`, which read and write keys as
  PKCS #8 and SubjectPublicKeyInfo, in DER and PEM, as RFC 9935 and RFC 9881
  specify.
- `MlKem1024.keyPairFromDecapsulationKey` and
  `MlDsa87.keyPairFromPrivateKey`, which rebuild and check a key pair from
  an expanded private key.
- `MlKem1024KeyPair.seed` and `MlDsa87KeyPair.seed`.
- The audit reads `pubspec.yaml` and reports cryptography packages in
  `dependencies` and `dependency_overrides`.
- A third audit severity, `note`, and `--fail-on=note`.

Testing:

- NIST ACVP vectors for SHA-384, SHA-512 and LMS, and Project Wycheproof
  vectors for AES-256-GCM, ML-KEM-1024 and ML-DSA-87. No defect was found.
- Key files are exchanged with OpenSSL in both directions.
- A Flutter app in `tool/flutter_check` runs a self-test on iOS and Android.
- The benchmark reports the median and the 5th and 95th percentiles.

Changed:

- The summary line of the audit and its JSON output gain a count of notes.
- The audit no longer reports the names of LMS parameter sets, which contain
  the name of their hash function.

No API was removed and no cryptographic output changed, so code written for
0.1.1 keeps working.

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
