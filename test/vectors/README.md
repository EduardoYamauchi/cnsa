# NIST ACVP test vectors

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

The subset keeps every test group for ML-KEM-1024 and ML-DSA-87 and drops the
other parameter sets. The HashML-DSA groups (`preHash` set to `preHash`) are
also dropped because this package only implements pure ML-DSA. Within each
case only the fields the tests read are kept. No value was edited.

## Regenerating

Clone ACVP-Server, then run from the root of this package:

```sh
dart run tool/extract_acvp_vectors.dart \
  /path/to/ACVP-Server/gen-val/json-files <commit-hash>
```

## Why they are not in the published package

The files add up to about 4 MB. They are excluded from the pub.dev archive
through `.pubignore`, and the tests in `test/acvp/` skip themselves when the
files are absent.
