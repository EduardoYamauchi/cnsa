# cnsa

[![pub.dev](https://img.shields.io/pub/v/cnsa?logo=dart&label=pub.dev)](https://pub.dev/packages/cnsa)
[![pub points](https://img.shields.io/pub/points/cnsa?logo=dart&label=pub%20points)](https://pub.dev/packages/cnsa/score)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Dart SDK](https://img.shields.io/badge/Dart-%5E3.9.0-0175c2?logo=dart)](pubspec.yaml)
[![platforms](https://img.shields.io/badge/platforms-VM%20%7C%20Flutter%20%7C%20JS%20%7C%20Wasm-0175c2)](#testing)

[![CI](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/EduardoYamauchi/cnsa/badge)](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/cnsa)
[![NIST ACVP](https://img.shields.io/badge/NIST%20ACVP-240%20of%20240%20vectors-2ea043)](#testing)
[![interop](https://img.shields.io/badge/interop-OpenSSL%203.6-2ea043?logo=openssl)](#testing)
[![coverage](https://img.shields.io/badge/coverage-99%25%20enforced%20in%20CI-2ea043)](#project-signals)
[![dependencies](https://img.shields.io/badge/dependencies-0-2ea043)](pubspec.yaml)

[![audit](https://img.shields.io/badge/independent%20audit-none%20yet-bf8700)](#limitations)
[![FIPS 140-3](https://img.shields.io/badge/FIPS%20140--3-not%20validated-bf8700)](#limitations)

The CNSA 2.0 algorithm suite in pure Dart, and nothing else.

CNSA 2.0 is the list of algorithms the NSA requires for US national security
systems. It is short, and every algorithm comes with exactly one approved
strength. This package follows the same rule: there is no parameter set to
choose and no weaker option to pick by accident.

| Purpose | Algorithm | Standard | API |
| --- | --- | --- | --- |
| Key establishment | ML-KEM-1024 | FIPS 203 | `MlKem1024` |
| Digital signatures | ML-DSA-87 | FIPS 204 | `MlDsa87` |
| Authenticated encryption | AES-256-GCM | FIPS 197, SP 800-38D | `Aes256Gcm` |
| Hashing | SHA-384, SHA-512 | FIPS 180-4 | `Sha384`, `Sha512` |

It has no dependencies and runs on every Dart platform: mobile, desktop,
server and the web (JavaScript and WebAssembly).

## Status

> **Not audited.** This package has not been reviewed by an independent
> party and is not FIPS 140-3 validated. It is a young implementation. Do not
> use it to protect data that matters until people who do this for a living
> have looked at it.

What can be said today is that the code matches the standards byte for byte
on every official test vector it was given. See [Testing](#testing) for the
details. Correct output is necessary for security. It is not sufficient, and
the [limitations](#limitations) below are real.

## Project signals

These are facts you can check, not promises. Each one links to its evidence.

| Signal | What it means | Evidence |
| --- | --- | --- |
| NIST ACVP vectors | All 240 official cases for ML-KEM-1024 and pure ML-DSA-87 pass | [`test/acvp`](test/acvp), run on every commit |
| Independent implementation | Keys, ciphertexts and signatures work with OpenSSL 3.6 in both directions | [`test/interop`](test/interop) |
| Line coverage | 99.8% of `lib/`. CI fails below 99% | [CI coverage job](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Platforms | The same tests pass on the Dart VM, JavaScript and WebAssembly, on the oldest supported SDK and the newest | [CI test matrix](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Supply chain | No runtime dependencies. Every GitHub Action is pinned to a commit hash and kept current by Dependabot | [`pubspec.yaml`](pubspec.yaml), [`.github`](.github) |
| Releases | Published from CI with a short-lived OIDC token, behind a manual approval. No publishing secret is stored anywhere | [`publish.yml`](.github/workflows/publish.yml) |
| Repository health | OpenSSF Scorecard runs weekly and on every push | [Scorecard report](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/cnsa) |
| Vulnerability reports | Private reporting is enabled | [SECURITY.md](SECURITY.md) |
| Static analysis | Strict analyzer settings, zero warnings, every public member documented | [`analysis_options.yaml`](analysis_options.yaml) |
| Known risks | Tracked in the open, with severity and status | [Risk register](doc/SECURITY_REVIEW.md) |

And the two signals that are missing:

| Signal | State |
| --- | --- |
| Independent security audit | None yet |
| FIPS 140-3 validation | Not validated, and a pure Dart library is unlikely to ever be |

## Install

```sh
dart pub add cnsa
```

```dart
import 'package:cnsa/cnsa.dart';
```

## Usage

All inputs and outputs are `Uint8List`.

### Key establishment with ML-KEM-1024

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

### Signatures with ML-DSA-87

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

### Encryption with AES-256-GCM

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

The 32-byte secret from ML-KEM-1024 is a valid AES-256 key, so the two fit
together directly. [`example/cnsa_example.dart`](example/cnsa_example.dart)
shows a complete signed and encrypted exchange.

### Hashing with SHA-384 and SHA-512

```dart
final digest = Sha384.hash(data);

// Or feed the input in pieces
final hasher = Sha512()
  ..update(firstChunk)
  ..update(secondChunk);
final digest512 = hasher.digest();
```

### Storing keys as seeds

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

## Sizes

All sizes are in bytes.

| ML-KEM-1024 | Size |
| --- | --- |
| Encapsulation key (public) | 1568 |
| Decapsulation key (private) | 3168 |
| Ciphertext | 1568 |
| Shared secret | 32 |
| Seed | 64 |

| ML-DSA-87 | Size |
| --- | --- |
| Public key | 2592 |
| Private key | 4896 |
| Signature | 4627 |
| Seed | 32 |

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

## Limitations

- **No audit and no validation.** Nobody independent has reviewed this code.
  Using approved algorithms is not the same as using a validated module, and
  compliance programs usually require the second.
- **Timing side channels.** Dart offers no way to guarantee constant-time
  execution. The JIT, the garbage collector and integer division all get in
  the way. The code compares tags and selects the ML-KEM rejection secret
  without branching on secrets, but that is best effort. If an attacker can
  measure how long your private key operations take, assume this package
  leaks. The [risk register](doc/SECURITY_REVIEW.md) lists the specific
  weaknesses and what is planned for each.
- **Secrets in memory.** Dart cannot reliably erase memory. Keys may stay in
  the heap until the garbage collector reuses the space.
- **Randomness.** Keys and nonces come from `Random.secure()`. The package is
  only as good as the platform's random number generator.
- **Speed.** The code is written to be read. AES-256-GCM in particular is
  much slower than a native library with hardware support.
- **Node.js.** Not supported. In our test run `Random.secure()` from the Dart
  SDK failed under Node 26, so anything that needs randomness does not work
  there.

## Performance

Measured on an Apple M2 Max with Dart 3.12, compiled ahead of time. Run
`dart run benchmark/benchmark.dart` for your own numbers.

| Operation | Time |
| --- | --- |
| ML-KEM-1024 key generation | 0.53 ms |
| ML-KEM-1024 encapsulate | 0.53 ms |
| ML-KEM-1024 decapsulate | 0.63 ms |
| ML-DSA-87 key generation | 2.4 ms |
| ML-DSA-87 sign | 3.8 ms |
| ML-DSA-87 verify | 2.3 ms |
| AES-256-GCM, 1 MiB | 80 ms |
| SHA-384 or SHA-512, 1 MiB | 12 ms |

## Design notes

The source is meant to be read next to the standards. Functions cite the
algorithm number they implement, and names follow the FIPS documents.

- Parameters are compile-time constants. There is no runtime switch between
  parameter sets, so there is nothing to misconfigure.
- Arithmetic never needs more than 53 bits. That is why the same code is
  correct on the VM and on the web, where integers are doubles.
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
