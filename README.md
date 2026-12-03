# cnsa

Minimal pure Dart implementation of the CNSA 2.0 cryptography suite, with a
command that finds everything else in your code.

[![pub.dev](https://img.shields.io/pub/v/cnsa?logo=dart&label=pub.dev)](https://pub.dev/packages/cnsa)
[![pub points](https://img.shields.io/pub/points/cnsa?logo=dart&label=pub%20points)](https://pub.dev/packages/cnsa/score)
[![CI](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/EduardoYamauchi/cnsa/badge)](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/cnsa)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[![NIST ACVP](https://img.shields.io/badge/NIST%20ACVP-240%20of%20240%20vectors-2ea043)](#testing)
[![interop](https://img.shields.io/badge/interop-OpenSSL%203.6-2ea043?logo=openssl)](#testing)
[![coverage](https://img.shields.io/badge/coverage-99%25%20enforced%20in%20CI-2ea043)](#project-signals)
[![dependencies](https://img.shields.io/badge/dependencies-0-2ea043)](pubspec.yaml)
[![platforms](https://img.shields.io/badge/platforms-VM%20%7C%20Flutter%20%7C%20JS%20%7C%20Wasm-0175c2)](#testing)
[![audit](https://img.shields.io/badge/independent%20audit-none%20yet-bf8700)](#security)
[![FIPS 140-3](https://img.shields.io/badge/FIPS%20140--3-not%20validated-bf8700)](#security)

- **Only CNSA 2.0.** ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and
  SHA-512. Each one at the single strength the suite approves, so there is no
  parameter to choose and no weaker option to pick by accident.
- **Pure Dart, zero dependencies.** Runs on mobile, desktop, server and the
  web, compiled to JavaScript or WebAssembly.
- **Checked against the standards.** All 240 NIST ACVP vectors for these
  parameter sets pass, and keys and signatures interoperate with OpenSSL.
- **Audits your project.** `dart run cnsa:audit` reports MD5, SHA-1, SHA-256,
  RSA, ECDSA, X25519 and every other algorithm outside the suite.
- **Readable.** The code follows the FIPS documents and cites the algorithm
  number each function implements.

Not independently audited yet. See [Security](#security) before you rely on
it.

## Quick start

```sh
dart pub add cnsa
```

```dart
import 'dart:convert';

import 'package:cnsa/cnsa.dart';

void main() {
  // Bob publishes an encapsulation key.
  final bob = MlKem1024.generateKeyPair();

  // Alice derives a shared secret from it and encrypts a message.
  final sent = MlKem1024.encapsulate(bob.encapsulationKey);
  final nonce = Aes256Gcm.generateNonce();
  final sealed = Aes256Gcm(sent.sharedSecret).seal(
    nonce: nonce,
    plaintext: utf8.encode('hello, post-quantum world'),
  );

  // Bob recovers the same secret from the ciphertext and decrypts.
  final secret = MlKem1024.decapsulate(bob.decapsulationKey, sent.ciphertext);
  final opened = Aes256Gcm(secret).open(nonce: nonce, ciphertext: sealed);

  print(utf8.decode(opened)); // hello, post-quantum world
}
```

[`example/cnsa_example.dart`](example/cnsa_example.dart) adds signatures to
the same exchange, so Alice knows the key really is Bob's.

## What CNSA 2.0 is

CNSA 2.0 is the list of algorithms the NSA requires for US national security
systems. It replaces RSA and elliptic curves with algorithms designed to
resist quantum computers, and it is short:

| Purpose | Algorithm | Standard | API |
| --- | --- | --- | --- |
| Key establishment | ML-KEM-1024 | FIPS 203 | `MlKem1024` |
| Digital signatures | ML-DSA-87 | FIPS 204 | `MlDsa87` |
| Authenticated encryption | AES-256-GCM | FIPS 197, SP 800-38D | `Aes256Gcm` |
| Hashing | SHA-384, SHA-512 | FIPS 180-4 | `Sha384`, `Sha512` |

The suite also lists LMS and XMSS for signing firmware. They are
[not implemented yet](#what-is-left-out).

## Usage

All inputs and outputs are `Uint8List`.

### ML-KEM-1024 shared secrets

A KEM lets two parties agree on a secret over a channel an attacker can read.
The receiver publishes an encapsulation key. The sender uses it to produce a
shared secret and a ciphertext, and the receiver turns the ciphertext back
into the same secret.

```dart
// Receiver
final receiver = MlKem1024.generateKeyPair();

// Sender, who only knows receiver.encapsulationKey
final sent = MlKem1024.encapsulate(receiver.encapsulationKey);

// Receiver, after getting sent.ciphertext
final sharedSecret = MlKem1024.decapsulate(
  receiver.decapsulationKey,
  sent.ciphertext,
);

// sharedSecret equals sent.sharedSecret
```

Decapsulating a ciphertext that was tampered with does not throw. It returns
a different secret, so the two sides simply fail to understand each other.
FIPS 203 requires this behaviour because an error would leak information
about the private key.

ML-KEM does not tell you who you are talking to. Sign the encapsulation key
with ML-DSA-87 if you need that.

### ML-DSA-87 signatures

```dart
final signer = MlDsa87.generateKeyPair();

final signature = MlDsa87.sign(signer.privateKey, message);

final isValid = MlDsa87.verify(signer.publicKey, message, signature);
```

A context string ties a signature to one purpose. A signature made with one
context does not verify with another.

```dart
final context = utf8.encode('example.com/firmware');

final signature = MlDsa87.sign(signer.privateKey, message, context: context);
final isValid = MlDsa87.verify(
  signer.publicKey,
  message,
  signature,
  context: context,
);
```

Signing is hedged by default, which means fresh randomness goes into every
signature. Pass `deterministic: true` if you need the same input to always
give the same signature.

### AES-256-GCM encryption

```dart
final key = Aes256Gcm.generateKey();
final cipher = Aes256Gcm(key);

final nonce = Aes256Gcm.generateNonce();
final sealed = cipher.seal(
  nonce: nonce,
  plaintext: message,
  associatedData: header, // optional, authenticated but not encrypted
);

final opened = cipher.open(
  nonce: nonce,
  ciphertext: sealed,
  associatedData: header,
);
```

`seal` returns the ciphertext followed by a 16-byte tag. `open` throws
`AuthenticationException` if the ciphertext, the tag, the nonce, the
associated data or the key is wrong.

Never use a nonce twice with the same key. Doing so breaks both the
confidentiality and the authenticity of GCM. With random nonces, change the
key before 2^32 messages.

### SHA-384 and SHA-512 hashing

```dart
final digest = Sha384.hash(data);

// Or feed the input in pieces
final hasher = Sha512()
  ..update(firstChunk)
  ..update(secondChunk);
final digest512 = hasher.digest();
```

### Keys from seeds

Both key pairs can be rebuilt from a short seed, which is easier to store
than the full private key. A seed is as sensitive as the private key.

```dart
final kemKeys = MlKem1024.keyPairFromSeed(seed64); // 64 bytes
final dsaKeys = MlDsa87.keyPairFromSeed(seed32); // 32 bytes
```

### Errors

Bad data raises a `CnsaException`: `InvalidKeyException`,
`InvalidCiphertextException` or `AuthenticationException`. Calling the API
incorrectly, for example with a nonce of the wrong length, raises an
`ArgumentError`. `MlDsa87.verify` returns `false` for any signature it does
not accept.

### Sizes

All sizes are in bytes.

| | Public key | Private key | Output | Seed |
| --- | --- | --- | --- | --- |
| ML-KEM-1024 | 1568 | 3168 | 1568 ciphertext, 32 shared secret | 64 |
| ML-DSA-87 | 2592 | 4896 | 4627 signature | 32 |

## Audit your project

Moving to CNSA 2.0 starts with knowing what you use today. The audit command
reads the Dart source of a project and reports every algorithm outside the
suite.

```sh
dart run cnsa:audit
```

```text
lib/auth/token.dart:18:22  warning  sha2-short  SHA-224, SHA-256 and the truncated SHA-512 variants are not part of CNSA 2.0. Use SHA-384 or SHA-512.
lib/auth/token.dart:31:17  warning  rsa  RSA is not quantum-resistant and is not part of CNSA 2.0. Use ML-KEM-1024 for key establishment and ML-DSA-87 for signatures.
lib/cache/etag.dart:9:19  error  md5  MD5 is broken. Use SHA-384 or SHA-512.

1 error and 2 warnings in 57 files.
```

It exits with code 1 when it finds something, so it works as a CI gate:

```yaml
- run: dart run cnsa:audit lib
```

To audit a project that does not depend on this package, install the command
once and run it anywhere:

```sh
dart pub global activate cnsa
cnsa_audit lib
```

| Option | Effect |
| --- | --- |
| `[paths]` | Files or directories to check. Default: the current directory |
| `--format=json` | Machine-readable output |
| `--fail-on=error` | Only broken algorithms fail the run. Also `warning` (default) and `never` |
| `--list-rules` | Print every rule |

Broken algorithms (MD5, SHA-1, DES, RC4) are errors. Everything else outside
the suite is a warning: shorter SHA-2 and AES variants, other ciphers, RSA,
elliptic curves, Diffie-Hellman, and post-quantum algorithms or parameter
sets that CNSA 2.0 did not pick.

To accept a finding, put `// cnsa-audit: ignore` on the line or on the line
above. `// cnsa-audit: ignore-file` covers a whole file.

The audit matches names in code and string literals and skips comments. A
finding is a place to review, not proof of a problem. A clean report does not
prove compliance either: it cannot see algorithms chosen at runtime, native
code, or what your server negotiates over TLS.

## What is left out

Anything CNSA 2.0 does not list is absent on purpose.

- **Other parameter sets.** ML-KEM-512, ML-KEM-768, ML-DSA-44 and ML-DSA-65
  are valid NIST standards, but CNSA 2.0 does not approve them. The same goes
  for AES-128, AES-192 and SHA-256.
- **SHA-3 as a public API.** SHA-3 and SHAKE are implemented because ML-KEM
  and ML-DSA are built on them, but they are internal.
- **HashML-DSA.** Only pure ML-DSA is provided. The
  [CNSA 2.0 TLS profile draft](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.html)
  does not permit the pre-hash variant.
- **LMS and XMSS.** CNSA 2.0 lists these stateful hash-based signatures for
  firmware and software signing. They are not implemented yet. Signature
  verification is planned. Signing is unlikely to ever be added, because
  SP 800-208 expects the private key to live in a hardware module.

## Security

This package has not been reviewed by an independent party and is not
FIPS 140-3 validated. What can be shown today is that its output matches the
standards on every official vector it was given. That is necessary for
security, and it is not sufficient.

### Project signals

These are facts you can check. Each one links to its evidence.

| Signal | What it means | Evidence |
| --- | --- | --- |
| NIST ACVP vectors | All 240 official cases for ML-KEM-1024 and pure ML-DSA-87 pass | [`test/acvp`](test/acvp), run on every commit |
| Independent implementation | Keys, ciphertexts and signatures work with OpenSSL 3.6 in both directions | [`test/interop`](test/interop) |
| Line coverage | More than 99% of `lib/`. CI fails below 99% | [CI coverage job](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Platforms | The same tests pass on the Dart VM, JavaScript and WebAssembly, on the oldest supported SDK and the newest | [CI test matrix](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Supply chain | No runtime dependencies. Every GitHub Action is pinned to a commit hash and kept current by Dependabot | [`pubspec.yaml`](pubspec.yaml), [`.github`](.github) |
| Releases | Published from CI with a short-lived OIDC token, behind a manual approval. No publishing secret is stored anywhere | [`publish.yml`](.github/workflows/publish.yml) |
| Repository health | OpenSSF Scorecard runs weekly and on every push | [Scorecard report](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/cnsa) |
| Vulnerability reports | Private reporting is enabled | [SECURITY.md](SECURITY.md) |
| Static analysis | Strict analyzer settings, zero warnings, every public member documented | [`analysis_options.yaml`](analysis_options.yaml) |
| No division on secrets | The ML-KEM and ML-DSA code contains no `%` or `~/`, the cause of KyberSlash. A test fails if one comes back | [`test/no_division_test.dart`](test/no_division_test.dart) |
| Self-audit | The package passes its own CNSA 2.0 audit in CI | [CI analyze job](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Known risks | Tracked in the open, with severity and status | [Risk register](doc/SECURITY_REVIEW.md) |

Two signals are missing: an independent security audit, and FIPS 140-3
validation, which a pure Dart library is unlikely to ever get.

### Constant-timeness

Dart offers no way to guarantee constant-time execution, because the JIT and
the garbage collector decide what really runs. The source avoids the leaks
that are known for these algorithms. ML-KEM and ML-DSA never divide a secret
value, and a test fails if a division operator comes back. Tags are compared
and the ML-KEM rejection secret is selected without branching on secrets.

That is best effort. Nobody has measured the timing of the compiled code, and
AES and GHASH still use tables indexed by secret bytes. If an attacker can
measure how long your private key operations take, assume this package
leaks. The [risk register](doc/SECURITY_REVIEW.md) lists the specific
weaknesses and what is planned for each.

### Memory

Dart cannot reliably erase memory. Keys may stay in the heap until the
garbage collector reuses the space.

### Randomness

Keys and nonces come from `Random.secure()`. The package is only as good as
the platform's random number generator.

### Supply chain

There are no runtime dependencies, so nothing is pulled into your build
besides this package. Releases go out from CI through OIDC, which means no
publishing token exists to be stolen.

## Testing

The test suite compares this package with other sources of truth.

| Check | Scope |
| --- | --- |
| NIST ACVP vectors, ML-KEM-1024 | 80 cases: key generation, encapsulation, decapsulation with implicit rejection, both key checks |
| NIST ACVP vectors, ML-DSA-87 | 160 cases: key generation, signing (hedged, deterministic, external mu), verification of valid and invalid signatures |
| OpenSSL 3.6 interoperability | ML-KEM-1024 and ML-DSA-87 in both directions, with and without context |
| AES-256-GCM | GCM specification test cases 13 to 16, the FIPS 197 example, 50 cases compared with OpenSSL |
| SHA-384, SHA-512 | FIPS 180-4 examples, 25 input lengths compared with OpenSSL |
| SHA-3, SHAKE | FIPS 202 example, 25 input lengths compared with OpenSSL |

The ACVP vectors come from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit
`c719d09`. Every ML-KEM-1024 case and every pure ML-DSA-87 case in that
commit is included. [`test/vectors/README.md`](test/vectors/README.md) says
how to regenerate them.

The ACVP and OpenSSL checks read files and run processes, so they run on the
Dart VM only. Everything else also runs in Chrome, compiled to JavaScript and
to WebAssembly. A portable known-answer test pins the output of every
ML-KEM-1024 and ML-DSA-87 operation, which shows that the web builds produce
the same bytes as the VM.

```sh
dart test                          # Dart VM, includes ACVP and OpenSSL
dart test -p chrome                # JavaScript
dart test -p chrome -c dart2wasm   # WebAssembly
```

The vector files are about 4 MB, so they live in the repository and are not
part of the published package. The conformance tests skip themselves when
the files are missing. The OpenSSL tests skip themselves when `openssl` 3.5
or later is not installed.

Node.js is not supported. In our test run `Random.secure()` from the Dart SDK
failed under Node 26, so anything that needs randomness does not work there.

## Speed

Measured on an Apple M2 Max with Dart 3.12, compiled ahead of time. Run
`dart run benchmark/benchmark.dart` for your own numbers.

| Operation | Time |
| --- | --- |
| ML-KEM-1024 key generation | 0.55 ms |
| ML-KEM-1024 encapsulate | 0.55 ms |
| ML-KEM-1024 decapsulate | 0.65 ms |
| ML-DSA-87 key generation | 2.4 ms |
| ML-DSA-87 sign | 4.1 ms |
| ML-DSA-87 verify | 2.4 ms |
| AES-256-GCM, 1 MiB | 82 ms |
| SHA-384 or SHA-512, 1 MiB | 13 ms |

The code is written to be read. AES-256-GCM in particular is much slower
than a native library with hardware support.

## Design notes

The source is meant to be read next to the standards. Functions cite the
algorithm number they implement, and names follow the FIPS documents.

- Parameters are compile-time constants. There is no runtime switch between
  parameter sets, so there is nothing to misconfigure.
- Arithmetic never needs more than 53 bits. That is why the same code is
  correct on the VM and on the web, where integers are doubles.
- Modular reduction never divides. ML-KEM uses an integer Barrett reduction.
  ML-DSA products are too wide for that on the web, so it multiplies by the
  reciprocal of q in double precision and corrects the result with integers.
- Tables are computed, not typed. The AES S-box and the NTT roots are derived
  from their definitions when the library loads.
- The deterministic core of each algorithm takes its randomness as an
  argument. Tests call that core with the inputs from the NIST vectors. The
  public API wraps it and always supplies secure randomness.

## References

- [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF), NSA
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), Module-Lattice-Based Key-Encapsulation Mechanism Standard
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), Module-Lattice-Based Digital Signature Standard
- [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), Advanced Encryption Standard
- [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), Galois/Counter Mode
- [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), Secure Hash Standard
- [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), SHA-3 Standard

## Contributing

Bug reports and reviews are welcome, especially from people who know this
field. Please report security problems privately as described in
[SECURITY.md](SECURITY.md).

Before opening a pull request:

```sh
dart format .
dart analyze --fatal-infos
dart test
```

CI checks formatting with Dart 3.12.0, because the formatter's output changes
between SDK releases.

## License

[Apache License 2.0](LICENSE).

This project is not affiliated with or endorsed by the NSA or NIST.
