# Project Wycheproof test vectors

Wycheproof collects inputs that have broken real implementations: edge
cases, malformed encodings and known attacks. Each case says whether a
correct implementation must accept it or reject it.

- Source: <https://github.com/C2SP/wycheproof>, directory `testvectors_v1`
- Commit: see [`COMMIT`](COMMIT)
- License: Apache License 2.0, the same as this package

| File | What it covers | Cases |
| --- | --- | --- |
| `aes_256_gcm_test.json` | AES-256-GCM, 96-bit nonce, 128-bit tag | 66 |
| `mlkem_1024_test.json` | ML-KEM-1024 decapsulation, key given as a seed | 202 |
| `mlkem_1024_encaps_test.json` | ML-KEM-1024 encapsulation and key validation | 269 |
| `mlkem_1024_keygen_seed_test.json` | ML-KEM-1024 key generation | 100 |
| `mlkem_1024_semi_expanded_decaps_test.json` | ML-KEM-1024 decapsulation, expanded key | 9 |
| `mldsa_87_sign_seed_test.json` | ML-DSA-87 signing, key given as a seed | 96 |
| `mldsa_87_sign_noseed_test.json` | ML-DSA-87 signing, expanded key | 69 |
| `mldsa_87_verify_test.json` | ML-DSA-87 verification | 241 |
| `hmac_sha384_test.json` | HMAC-SHA-384, full and truncated tags | 174 |
| `hmac_sha512_test.json` | HMAC-SHA-512, full and truncated tags | 174 |
| `hkdf_sha384_test.json` | HKDF-SHA-384 | 83 |
| `hkdf_sha512_test.json` | HKDF-SHA-512 | 83 |

The ML-KEM, ML-DSA, HMAC and HKDF files are unmodified copies. `aes_256_gcm_test.json`
is a subset of `aes_gcm_test.json`: it keeps the one test group with a
256-bit key, a 96-bit nonce and a 128-bit tag, which is the only form of
AES-GCM this package offers. No test case was edited.

## Regenerating

Clone the Wycheproof repository, then run from the root of this package:

```sh
dart run tool/import_wycheproof_vectors.dart \
  /path/to/wycheproof/testvectors_v1 <commit-hash>
```
