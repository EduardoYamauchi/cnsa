# Test vectors

This directory holds known-answer vectors from two sources: NIST ACVP in
this directory, and Project Wycheproof in [`wycheproof/`](wycheproof/).

## NIST ACVP

These files are a subset of the vectors NIST publishes for its Automated
Cryptographic Validation Protocol.

- Source: <https://github.com/usnistgov/ACVP-Server>, directory
  `gen-val/json-files`
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- Original files: `internalProjection.json` of each suite listed below

| File | ACVP suite | Cases |
| --- | --- | --- |
| `ml_kem_1024_keygen.json` | ML-KEM-keyGen-FIPS203 | 25 |
| `ml_kem_1024_encap_decap.json` | ML-KEM-encapDecap-FIPS203 | 55 |
| `ml_dsa_87_keygen.json` | ML-DSA-keyGen-FIPS204 | 25 |
| `ml_dsa_87_siggen.json` | ML-DSA-sigGen-FIPS204 | 90 |
| `ml_dsa_87_sigver.json` | ML-DSA-sigVer-FIPS204 | 45 |
| `sha2_384.json` | SHA2-384-1.0 | 137 |
| `sha2_512.json` | SHA2-512-1.0 | 1029 |
| `lms_sigver.json` | LMS-sigVer-1.0 | 8 |
| `lms_sigver_sp800_208.json` | LMS-sigVer-SP800-208 | 8 |

The subset keeps every test group for ML-KEM-1024 and ML-DSA-87 and drops the
other parameter sets. The HashML-DSA groups (`preHash` set to `preHash`) are
also dropped because this package only implements pure ML-DSA. Within each
case only the fields the tests read are kept. No value was edited.

The SHA-2 files keep the functional cases whose length is a whole number of
bytes, because the API hashes bytes: 132 of the 1024 cases for SHA-384 and
all 1024 for SHA-512. They also keep the Monte Carlo case and the four large
data cases of each suite. The large data cases hash between 1 GiB and 8 GiB
each, so they only run when the environment variable `CNSA_LARGE_DATA_TESTS`
is set.

The LMS files keep every signature verification case of both suites, with
the public key of each group.

There are no ACVP vectors for AES-256-GCM here. The sample that ACVP-Server
publishes for `ACVP-AES-GCM-1.0` only has 128-bit keys. AES-256-GCM is
covered by the Wycheproof vectors, the test cases of the GCM specification
and a comparison with OpenSSL.

### Regenerating

Clone ACVP-Server, then run from the root of this package:

```sh
dart run tool/extract_acvp_vectors.dart \
  /path/to/ACVP-Server/gen-val/json-files <commit-hash>
```

## Why they are not in the published package

The files add up to about 15 MB. They are excluded from the pub.dev archive
through `.pubignore`, and the tests in `test/acvp/` and `test/wycheproof/`
skip themselves when the files are absent.
