# cnsa

Minimal pure Dart implementation of the CNSA 2.0 cryptography suite, with a
command that finds everything else in your code.

[![pub.dev](https://img.shields.io/pub/v/cnsa?logo=dart&label=pub.dev)](https://pub.dev/packages/cnsa)
[![pub points](https://img.shields.io/pub/points/cnsa?logo=dart&label=pub%20points)](https://pub.dev/packages/cnsa/score)
[![CI](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml/badge.svg)](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/EduardoYamauchi/cnsa/badge)](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/cnsa)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[![NIST ACVP](https://img.shields.io/badge/NIST%20ACVP-1422%20cases-2ea043)](#testing)
[![Wycheproof](https://img.shields.io/badge/Wycheproof-1566%20cases-2ea043)](#testing)
[![interop](https://img.shields.io/badge/interop-OpenSSL%203.6-2ea043?logo=openssl)](#testing)
[![coverage](https://img.shields.io/badge/coverage-99%25%20enforced%20in%20CI-2ea043)](#project-signals)
[![dependencies](https://img.shields.io/badge/dependencies-0-2ea043)](pubspec.yaml)
[![platforms](https://img.shields.io/badge/platforms-VM%20%7C%20iOS%20%7C%20Android%20%7C%20JS%20%7C%20Wasm-0175c2)](#testing)
[![timing](https://img.shields.io/badge/timing-measured%2C%20not%20guaranteed-bf8700)](#constant-timeness)
[![audit](https://img.shields.io/badge/independent%20audit-none%20yet-bf8700)](#security)
[![FIPS 140-3](https://img.shields.io/badge/FIPS%20140--3-not%20validated-bf8700)](#security)

- **Only CNSA 2.0.** ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, SHA-512
  and LMS signature verification, plus HMAC and HKDF built on SHA-384 and
  SHA-512. Each one at the strength the suite approves, so there is no
  weaker option to pick by accident.
- **Pure Dart, zero dependencies.** Runs on mobile, desktop, server and the
  web, compiled to JavaScript or WebAssembly.
- **Checked against the standards.** 1422 NIST ACVP cases, 750 NIST CAVP
  cases and 1566 Project Wycheproof cases pass. Keys, key files and
  signatures interoperate with OpenSSL.
- **Standard key files.** PEM and DER in the PKCS #8 and
  SubjectPublicKeyInfo formats of RFC 9935 and RFC 9881.
- **Audits your project.** `dart run cnsa:audit` reports MD5, SHA-1, SHA-256,
  RSA, ECDSA, X25519 and every other algorithm outside the suite, in your
  source and in the dependencies of your `pubspec.yaml`.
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
| Software and firmware signing | LMS, verification only | SP 800-208, RFC 8554 | `Lms` |

The suite also lists XMSS for signing firmware. It is
[not implemented](#what-is-left-out), and neither is LMS signing.

## Related packages

| Package | Use it for |
| --- | --- |
| **`cnsa`** (this one) | The CNSA 2.0 suite only: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, SHA-512 |
| [`purepq`](https://pub.dev/packages/purepq) | ML-KEM and ML-DSA at every level, and JSON Web Tokens signed with ML-DSA |
| [`http_pq`](https://pub.dev/packages/http_pq) | Signed and sealed HTTP requests and responses over ordinary HTTPS |

None of them brings in third-party code: `cnsa` and `purepq` have no
dependencies, and `http_pq` depends only on `cnsa`. Every package in a
dependency tree is one more way in for a poisoned release, so a test in
each repository fails if a new dependency appears.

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

final sealed = cipher.sealMessage(
  plaintext: message,
  associatedData: header, // optional, authenticated but not encrypted
);

final opened = cipher.openMessage(message: sealed, associatedData: header);
```

`sealMessage` picks a fresh random nonce and returns one value to store or
send: the 12-byte nonce, the ciphertext and the 16-byte tag. `openMessage`
throws `AuthenticationException` if any part of it, the associated data or
the key is wrong.

When a protocol defines its own nonces, or keeps them apart from the
ciphertext, pass the nonce yourself:

```dart
final nonce = Aes256Gcm.generateNonce();
final sealed = cipher.seal(nonce: nonce, plaintext: message);
final opened = cipher.open(nonce: nonce, ciphertext: sealed);
```

`seal` returns the ciphertext followed by the tag, without the nonce.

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

### HMAC and HKDF

```dart
// A tag that only holders of the key can compute
final tag = HmacSha384.mac(key, message);
final genuine = HmacSha384.verify(key, message, tag);

// AES-256-GCM keys from an ML-KEM-1024 shared secret
final messageKey = HkdfSha384.derive(
  sent.sharedSecret,
  Aes256Gcm.keyLength,
  info: utf8.encode('my-app v1 message key'),
);
```

HMAC follows RFC 2104 and HKDF follows RFC 5869, the extract-then-expand
key derivation that NIST SP 800-56C also describes. Both come with SHA-384
and SHA-512, the hash functions CNSA 2.0 names, and with no other hash.
`verify` accepts only a full tag and compares it in constant time.
`HkdfSha384.extract` and `expand` are there for protocols that specify the
two steps separately.

### LMS signature verification

LMS is a hash-based signature scheme that CNSA 2.0 approves for signing
software and firmware. An update client only needs to verify:

```dart
final isValid = Lms.verify(publicKey, firmwareImage, signature);
```

Every parameter set of SP 800-208 is accepted: SHA-256 and SHAKE256, with
256-bit or 192-bit outputs, tree heights from 5 to 25 and every Winternitz
width. The public key and the signature are in the single-tree LMS format of
RFC 8554, sections 5.3 and 5.4. An HSS public key with one level is an LMS
public key after the four bytes `00 00 00 01`, and its signature is an LMS
signature after four zero bytes.

There is no LMS signing here, on purpose. An LMS private key signs a fixed
number of messages, and using a one-time key twice lets an attacker forge
signatures. SP 800-208 requires that state to be kept in hardware.

### Keys from seeds

Both key pairs can be rebuilt from a short seed, which is easier to store
than the full private key. A seed is as sensitive as the private key.

```dart
final kemKeys = MlKem1024.keyPairFromSeed(seed64); // 64 bytes
final dsaKeys = MlDsa87.keyPairFromSeed(seed32); // 32 bytes
```

A key pair made from a seed, or by `generateKeyPair`, keeps it in
`keyPair.seed`.

### Key files

The API handles keys as the raw bytes that FIPS 203 and FIPS 204 define.
Certificates, key stores and tools such as OpenSSL exchange keys wrapped in
ASN.1 instead. `MlKem1024KeyCodec` and `MlDsa87KeyCodec` convert between the
two, as RFC 9935 and RFC 9881 specify.

```dart
final keys = MlDsa87.generateKeyPair();

// "BEGIN PUBLIC KEY", a SubjectPublicKeyInfo.
final publicPem = MlDsa87KeyCodec.publicKeyToPem(keys.publicKey);

// "BEGIN PRIVATE KEY", a PKCS #8 PrivateKeyInfo.
final privatePem = MlDsa87KeyCodec.privateKeyToPem(keys);

final publicKey = MlDsa87KeyCodec.publicKeyFromPem(publicPem);
final restored = MlDsa87KeyCodec.privateKeyFromPem(privatePem);
```

Each method has a `Der` twin that works on bytes.

A private key is written as its seed, the form both RFCs recommend: 86 bytes
of DER for ML-KEM-1024 and 54 for ML-DSA-87. All three forms the RFCs allow
are read: the seed, the expanded key, or both. When a file has both, they
must describe the same key. The decoder is strict and rejects anything that
is not canonical DER.

OpenSSL 3.5 or later reads these files, and the files it writes are read
here. The tests check both directions.

A PEM file of a private key is not encrypted. Encrypted PKCS #8 is not
supported, so protect the file like the key itself.

### Errors

Bad data raises a `CnsaException`: `InvalidKeyException`,
`InvalidCiphertextException` or `AuthenticationException`. Calling the API
incorrectly, for example with a nonce of the wrong length, raises an
`ArgumentError`. `MlDsa87.verify` returns `false` for any signature it does
not accept.

### Self-test on the device

The tests of this package run where it is developed. `CnsaSelfTest.run()`
runs where your application runs, on the phone, in the browser or on the
server, with the compiler and the build mode you ship.

```dart
final report = CnsaSelfTest.run();
if (!report.passed) {
  throw StateError('cnsa self-test failed:\n$report');
}
```

It computes a known answer for every algorithm and compares it with the
expected bytes. The checks that can refuse an input also get a damaged one
and must refuse it: a changed tag, a changed ciphertext, a changed
signature. The last check asks the secure random number generator for two
values, which must differ. `run` never throws. A check that throws is
reported as failed, with the text of what it threw.

The ten checks take about 35 ms in an ahead-of-time build on an Apple M2
Max. Most of that is one ML-DSA-87 signature of a message picked so that
signing has to discard 23 attempts, which exercises the rejection loop.

This is not the self-test of a FIPS 140-3 module, and a passing run says
nothing about side channels.

### Sizes

All sizes are in bytes.

| | Public key | Private key | Output | Seed |
| --- | --- | --- | --- | --- |
| ML-KEM-1024 | 1568 | 3168 | 1568 ciphertext, 32 shared secret | 64 |
| ML-DSA-87 | 2592 | 4896 | 4627 signature | 32 |

An LMS signature is between 780 and 9324 bytes, depending on the parameter
set. The public key is 56 bytes with a 256-bit hash and 48 with a 192-bit
one.

Quantum resistance costs bytes. Next to the classical algorithms that
CNSA 2.0 replaces, keys and signatures are 4 to 48 times larger:

![Dot plot of sizes in bytes on a log scale. ML-KEM-1024 public key and ciphertext 1,568. ML-DSA-87 public key 2,592 and signature 4,627. P-384 public key 97 and signature 96. RSA-3072 384 for each.](https://raw.githubusercontent.com/EduardoYamauchi/cnsa/main/doc/images/sizes-dark.png)

## Audit your project

Moving to CNSA 2.0 starts with knowing what you use today. The audit command
reads the Dart source of a project and its `pubspec.yaml`, and reports every
algorithm and every cryptography package outside the suite.

```sh
dart run cnsa:audit
```

```text
lib/auth/token.dart:18:22  warning  sha2-short  SHA-224, SHA-256 and the truncated SHA-512 variants are not part of CNSA 2.0. Use SHA-384 or SHA-512.
lib/auth/token.dart:31:17  warning  rsa  RSA is not quantum-resistant and is not part of CNSA 2.0. Use ML-KEM-1024 for key establishment and ML-DSA-87 for signatures.
lib/cache/etag.dart:9:19  error  md5  MD5 is broken. Use SHA-384 or SHA-512.
pubspec.yaml:12:3  note  dependency-crypto  This package provides cryptography beyond CNSA 2.0. Check that the project only uses CNSA 2.0 algorithms from it.
pubspec.yaml:14:3  warning  dependency-outside-suite  This package is built around algorithms that are not part of CNSA 2.0. Replace it with the CNSA 2.0 algorithm for the same job.

1 error and 3 warnings, 1 note in 58 files.
```

It exits with code 1 when it finds an error or a warning, so it works as a
CI gate:

```yaml
- run: dart run cnsa:audit lib pubspec.yaml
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
| `--format=json` | Machine-readable output. Its first field, `schemaVersion`, changes when a field is removed or changes meaning |
| `--fail-on=error` | Only broken algorithms fail the run. Also `note`, `warning` (default) and `never` |
| `--inventory` | Add the list of public-key algorithms in use, see [below](#inventory-for-a-post-quantum-migration). It also reads certificates, key files, and the configuration of OpenSSH and of TLS servers. In JSON it is the field `inventory` |
| `--format=cyclonedx` | Print that list alone, as a [CycloneDX bill of materials](#cyclonedx-bill-of-materials) |
| `--format=sarif` | Print the findings as a [SARIF 2.1.0 log](#sarif-for-code-scanning), for code scanning |
| `--list-rules` | Print every rule |

Broken algorithms (MD5, SHA-1, DES, RC4) are errors. Everything else outside
the suite is a warning: shorter SHA-2 and AES variants, other ciphers, RSA,
elliptic curves, Diffie-Hellman, and post-quantum algorithms or parameter
sets that CNSA 2.0 did not pick.

In `pubspec.yaml` the audit reads `dependencies` and `dependency_overrides`.
A package built around algorithms outside the suite, such as an X25519 or
RSA package, is a warning. A general cryptography package that also offers
CNSA 2.0 algorithms is a note: it is reported, and it does not change the
exit code unless you pass `--fail-on=note`.

To accept a finding, put `// cnsa-audit: ignore` on the line or on the line
above. `// cnsa-audit: ignore-file` covers a whole file. In `pubspec.yaml`
the same comments start with `#`.

The audit matches names in code and string literals and skips comments. A
finding is a place to review, not proof of a problem. A clean report does not
prove compliance either: it cannot see algorithms chosen at runtime, native
code, `dev_dependencies`, the packages your dependencies bring in, or what
your server negotiates over TLS.

### Inventory for a post-quantum migration

A migration starts with a list of the public-key cryptography in use.
`--inventory` adds that list to the report: every public-key algorithm the
files name, grouped by what it is used for, with the number of places and
each place.

```sh
dart run cnsa:audit --inventory lib pubspec.yaml
```

```text
Inventory of public-key algorithms

Key establishment
  ML-KEM-1024  2 places  part of CNSA 2.0
    lib/session.dart:12:17  MlKem1024
    lib/session.dart:40:21  MlKem1024
  X25519  1 place  outside CNSA 2.0 (curve25519, other-curve)
    lib/legacy/handshake.dart:8:19  X25519

Signatures
  Ed25519  2 places  outside CNSA 2.0 (curve25519, dependency-outside-suite, eddsa)
    lib/legacy/token.dart:31:17  Ed25519
    pubspec.yaml:14:3  ed25519_edwards

Use not visible in the name
  P-256  1 place  outside CNSA 2.0 (elliptic-curve, other-curve)
    lib/legacy/tls.dart:5:23  secp256r1
  RSA-2048  1 place  outside CNSA 2.0 (rsa, rsa-short-key)
    lib/legacy/keys.dart:22:58  2048
```

The inventory comes after the findings and before the summary line. The
names in brackets are the rules that reported the places. RSA, a bare curve
name and a pairing-friendly curve serve more than one purpose, so they sit
in the third group. The algorithms of CNSA 2.0 are listed too. They are not
findings and do not change the exit code.

With `--format=json` the list is the field `inventory`, after `findings`.
The field is there only with `--inventory`, so the report without the option
has the fields it had in 1.0.0, and `schemaVersion` is still 1.

| Field | Content |
| --- | --- |
| `algorithm` | The name, with the curve or the key size when the source shows one: `P-256`, `RSA-2048`, `Diffie-Hellman 2048-bit` |
| `use` | `key-establishment`, `signature` or `unspecified` |
| `inCnsa2` | `true` for ML-KEM-1024, ML-DSA-87, LMS and XMSS |
| `rules` | The identifiers of the rules that reported the places, sorted. Empty when no rule reports the algorithm |
| `count` | The number of places |
| `locations` | For each place: `file`, `line`, `column` and `match`, the text that named the algorithm |

Six rules tell the classical algorithms apart. All six are warnings.

| Rule | Reports | Examples |
| --- | --- | --- |
| `other-curve` | A named elliptic curve other than P-384 and P-521 | `secp256r1`, `P-256`, `secp256k1`, `P-224`, `brainpoolP256r1`, `X25519` |
| `eddsa` | EdDSA | `EdDSA`, `Ed25519`, `Ed448` |
| `dsa` | DSA of FIPS 186 | `DSA`, `SHA256withDSA`, `ssh-dss` |
| `dh-short-group` | A named Diffie-Hellman group below 3072 bits | `modp1024`, `ffdhe2048`, `diffie-hellman-group14-sha256` |
| `rsa-short-key` | An RSA key size below 3072 bits | `RSA-2048`, `RSAKeyGeneratorParameters(e, 2048, 64)` |
| `pairing` | Pairing-based cryptography | `BLS12-381`, `bn254`, `BlsSignature` |

Since 1.2.0 the `jose` rule, a warning too, reads the names that JWT and
JOSE libraries give to signatures with RSA and ECDSA: `RS256` to `RS512`,
`PS256` to `PS512`, `ES256`, `ES384`, `ES512` and `ES256K` (RFC 7518 and
RFC 8812). The inventory lists them as signatures, with the curve where the
name gives one: `ES512` is P-521. `ECDH-ES` is left to the `ecdh` rule and
`EdDSA` to the `eddsa` rule, so each place is reported once. `HS384` and
the other HMAC names are not reported.

The rules of 1.0.0 are unchanged, and a new rule can report the same text
as an older, more general one. `secp256r1` is an `elliptic-curve` finding,
because no elliptic curve is quantum-resistant, and an `other-curve`
finding, because it is not P-384. The number of warnings for the same code
can therefore be higher than with 1.0.0. The inventory counts such a place
once, under the specific name.

The thresholds are those of CNSA 1.0, the suite before this one:
ECDH and ECDSA on P-384, and RSA and Diffie-Hellman with a modulus of 3072
bits or more ([RFC 9151](https://www.rfc-editor.org/rfc/rfc9151), section 4).
The appendix of the NSA advisory that the rules follow gives the same
values, see [below](#where-the-inventory-rules-come-from).

What the inventory does not see, on top of the limits above:

- Certificates and key files in formats other than the ones listed in
  [Certificates and key files](#certificates-and-key-files), and those
  whose file name is not one it reads.
- An RSA key size, unless the number is joined to the name (`RSA-2048`) or
  stands on the same line as the name and a word such as `generate`, `bits`,
  `size` or `modulus`. A call spread over several lines is reported as RSA
  without a size. A number on such a line can also be something else.
- DSA written as `Dsa` or `dsa`. Code that implements ML-DSA uses those
  spellings, so only `DSA` and the names of its object identifiers count.
- Lines silenced with an ignore comment. Search the project for
  `cnsa-audit: ignore` when you record the inventory.
- LMS when the source only says `Lms` or `LMS`, which usually means
  something else in an application.

#### Certificates and key files

With `--inventory` the audit also reads certificates and key files: the
files ending in `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub` and `.p8`,
and since 1.3.0 the OpenSSH files `authorized_keys`, `known_hosts`, the
user keys `id_rsa`, `id_ecdsa`, `id_ed25519` and the others of that form,
and the server keys `ssh_host_*_key`. It records the algorithm of each key,
with the RSA key size and the curve read from the key itself, and the
algorithm the issuer of a certificate signed it with.

```text
Use not visible in the name
  RSA-2048  2 places  outside CNSA 2.0
    certs/server.crt:1:1  certificate key
    certs/server.key:1:1  private key
```

The match says what was read: `certificate key`, `certificate signature`,
`public key` or `private key`. A PEM file with several blocks, such as a
bundle of certificates, gives one place per block, at the line of its
`BEGIN` line. An OpenSSH key on one line is reported at the column of its
type, after any options or host names. A file with neither is read as DER.

Key files are part of the inventory only. They are not findings, have no
rule, and do not change the exit code, so the audit without `--inventory`
reports what it reported before. The file contents never appear in the
report.

What it reads: X.509 certificates, SubjectPublicKeyInfo public keys,
PKCS #8 private keys, and the older `RSA PRIVATE KEY`, `RSA PUBLIC KEY` and
`EC PRIVATE KEY` formats. XMSS and XMSS^MT keys
([RFC 9802](https://www.rfc-editor.org/rfc/rfc9802)) are listed as XMSS,
part of CNSA 2.0, as HSS keys are listed as LMS.

From OpenSSH it reads:

- public keys on one line, in `.pub` files, `authorized_keys` and
  `known_hosts`, with any options, host names, markers and comment;
- the `SSH2 PUBLIC KEY` blocks of
  [RFC 4716](https://www.rfc-editor.org/rfc/rfc4716), which
  `ssh-keygen -e` writes;
- `OPENSSH PRIVATE KEY` files, also when a passphrase protects them, since
  the public keys stand in clear before the encrypted part;
- RSA, DSA, ECDSA on P-256, P-384 and P-521, Ed25519, Ed448 and the
  security key types of OpenSSH, all listed as signature keys;
- OpenSSH certificates, by the type of their key. The size of an RSA key
  in a certificate is not read.

A line is read as a key only when the type it names is the type inside the
key, so a line that merely mentions `ssh-rsa` is not a place.

What it skips: encrypted PKCS #8 private keys, whose algorithm is not
visible, PKCS #12 files, and keys of algorithms it does not know. The key
size of the issuer of a certificate is not in the certificate, so its
signature is listed as `RSA` or `ECDSA` without one.

#### OpenSSH configuration files

With `--inventory` the audit also reads `sshd_config`, `ssh_config` and the
`.conf` files of `sshd_config.d` and `ssh_config.d`. It records each
algorithm these lists name, at the column of the name:

- `KexAlgorithms`, as key establishment;
- `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
  `HostbasedAcceptedAlgorithms` and `CASignatureAlgorithms`, with their
  older names, as signatures.

```text
Key establishment
  ML-KEM-1024  1 place  part of CNSA 2.0
    etc/ssh/sshd_config:1:15  mlkem1024nistp384-sha384
  P-384  1 place  outside CNSA 2.0
    etc/ssh/sshd_config:1:15  mlkem1024nistp384-sha384
```

A hybrid key exchange of [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042),
such as `mlkem1024nistp384-sha384`, gives one place for each of its two
algorithms, and so does `sntrup761x25519-sha512`. A list that starts with
`-` removes names from the defaults and is not recorded. Names with a
wildcard and names the audit does not know are skipped. As with key files,
these places are part of the inventory only and never change the exit code.

The audit does not know the defaults of OpenSSH, which apply when a file
lists nothing and change from one version to the next. `sshd -T` and
`ssh -G host` print the lists a server or a client really uses; save that
output as `sshd_config` or `ssh_config` and the audit reads it too.

#### TLS server configuration files

Since 1.5.0, with `--inventory` the audit also reads the TLS settings of
web servers and of OpenSSL: `nginx.conf`, `httpd.conf`, `apache2.conf`,
`ssl.conf`, `haproxy.cfg`, `openssl.cnf` and other `.cnf` files whose name
starts with `openssl`, and the `.conf` files under a directory named
`nginx`, `apache2`, `httpd`, `haproxy`, `conf.d`, `sites-available`,
`sites-enabled`, `conf-available`, `conf-enabled`, `mods-available` or
`mods-enabled`. It records each group of key establishment and each
signature scheme these settings list, at the column of the name:

| Program | Settings read |
| --- | --- |
| nginx | `ssl_ecdh_curve`, and `Groups`, `Curves` and `SignatureAlgorithms` in `ssl_conf_command`, also with a prefix such as `proxy_` |
| Apache httpd | `Groups`, `Curves` and `SignatureAlgorithms` in `SSLOpenSSLConfCmd` |
| HAProxy | `ssl-default-bind-curves`, `ssl-default-server-curves`, the `sigalgs` and `client-sigalgs` siblings, and `curves`, `sigalgs` and `client-sigalgs` on `bind`, `server` and `default-server` lines |
| OpenSSL | `Groups`, `Curves`, `SignatureAlgorithms`, `ClientSignatureAlgorithms`, `SigAlgs` and `ClientSigAlgs` |

```text
Key establishment
  ML-KEM-1024  1 place  part of CNSA 2.0
    etc/nginx/nginx.conf:12:20  SecP384r1MLKEM1024
  ML-KEM-768  1 place  outside CNSA 2.0
    etc/nginx/nginx.conf:12:39  X25519MLKEM768
```

It knows the NIST curves under their TLS and OpenSSL names, X25519, X448,
the finite field groups of RFC 7919, ML-KEM alone and in the hybrids
`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, the draft
hybrid `X25519Kyber768Draft00`, and as signatures ECDSA, RSA, DSA, Ed25519,
Ed448 and ML-DSA. A hybrid gives one place for each of its two algorithms,
as in OpenSSH. A name after `-` is removed from a list and not reported.
The markers `?` and `*` of OpenSSL 3.5 are skipped, and so are the names it
does not know.

What it does not read: the cipher suites, whose key exchange in TLS 1.2
names no curve, the certificates a setting points to (list them with the
rest of the project for the audit to read them), and the defaults of each
program, which apply when a file lists no group. They change from one
version to the next, so a server whose file lists nothing is not in the
inventory.

### CycloneDX bill of materials

`--format=cyclonedx` prints the inventory as a
[CycloneDX](https://cyclonedx.org/) 1.6 bill of materials, for the tools
that collect cryptography inventories in that format (a CBOM).

```sh
dart run cnsa:audit --format=cyclonedx lib pubspec.yaml > cbom.json
```

Each algorithm of the inventory is a component of type
`cryptographic-asset`:

| Field | Content |
| --- | --- |
| `name` | The name of the algorithm, as in the inventory |
| `cryptoProperties.algorithmProperties.primitive` | `kem`, `key-agree` or `signature`, and `unknown` where the name does not say, as for RSA and a bare curve name |
| `...parameterSetIdentifier` | The key size or parameter set when the name has one: `2048` for `RSA-2048`, `1024` for `ML-KEM-1024` |
| `...nistQuantumSecurityLevel` | 0 for a classical algorithm. For ML-KEM and ML-DSA, the category of the parameter set in FIPS 203 and FIPS 204. Absent for the other post-quantum algorithms, where it depends on parameters the name does not show |
| `evidence.occurrences` | Each place: `location` is the file, `line` the line, `offset` the column and `symbol` the text that named the algorithm |
| `properties` | `cnsa:inCnsa2`, `cnsa:use` and one `cnsa:rule` for each rule that reported the algorithm |

The output holds the inventory and not the findings. The exit code is the
one the other formats give. Every run writes a new serial number and the
time of the run.

Limits of this output:

- The `curve` field and the object identifier are not filled in. A curve
  is in the name of its component.
- The `cnsa:` property names are not registered in the CycloneDX property
  taxonomy.
- It was not checked with the CycloneDX tools. We checked a sample with 22
  components against `bom-1.6.schema.json` with a validator of our own,
  which covers the parts of JSON Schema that the sample exercises.

### SARIF for code scanning

`--format=sarif` prints the findings as a
[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log, the format that code scanning services read. Each finding is a result
with the rule, its severity as the level, and the line and columns of the
match. The log lists every rule of the audit. The exit code is the same as
with the other formats.

```sh
dart run cnsa:audit --format=sarif lib pubspec.yaml > cnsa-audit.sarif
```

On GitHub the file can go to code scanning with the `upload-sarif` action
of `github/codeql-action`. The findings then show on the pull request. The
inventory is not part of the log.

### Where the inventory rules come from

The six rules follow the NSA Cybersecurity Advisory
[Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
(PP-26-4956, version 1.0, December 2026). Its first action is an inventory
of where cryptography is used. Up to 1.1.3 the rules rested on passages of
the advisory quoted in a secondary source, because we had not read it. For
1.2.0 we read the advisory itself. The quoted passages match its text, and
no rule had to change.

What the advisory says, and what each rule makes of it:

| Rule | In the advisory | Decided by this package |
| --- | --- | --- |
| `--inventory` | Action 1: "Record which algorithms each system uses for key establishment, signatures, and certificates" | The advisory means systems: TLS, IPsec, SSH, PKI and certificates, code signing, Wi-Fi and identity credentials. The audit reads one code base: names in the source, since 1.2.0 the keys of certificates and key files in the formats [listed above](#certificates-and-key-files), since 1.4.0 the configuration of OpenSSH and since 1.5.0 that of TLS servers |
| `dsa` | Action 1 lists DSA | Which spellings count |
| `other-curve` | Action 1: elliptic curves other than P-384 or P-521 for ECDH or ECDSA | The advisory names no curve to report. The rule reports every named curve other than those two, Curve25519 and Curve448 included. The CNSA 1.0 table of the appendix lists P-384 only. The rule follows action 1 and leaves P-521 to the `elliptic-curve` rule |
| `eddsa` | Action 1 lists EdDSA | Ed25519 and Ed448 are reported as EdDSA |
| `dh-short-group` | Action 1 lists deprecated Diffie-Hellman groups. Action 2 gives IKE groups 22 to 24 as an example, and the appendix sets a minimum of 3072 bits for Diffie-Hellman in CNSA 1.0 | The rule reports the named groups below 3072 bits, IKE groups 22 to 24 among them |
| `pairing` | Action 1 lists pairing-based cryptography | Which names count: pairing-friendly curves, BLS signatures, KZG and Groth16 |
| `rsa-short-key` | Action 3: RSA 3K or P-384 as the base size for roots, with a footnote that 2K may be needed for legacy support. The appendix sets a minimum of 3072 bits for RSA in CNSA 1.0, for key establishment and for signatures | The rule reports every RSA key size below 3072 bits in the source, not only roots. It cannot tell which keys serve legacy support |

Action 1 gives DSA, the curves, EdDSA, the Diffie-Hellman groups and
pairings as examples of algorithms not approved in CNSA 2.0 or CNSA 1.0. It
gives no reason for the list and says nothing about how strong each of
those algorithms is.

The secondary source the rules first relied on,
[What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/)
by Filippo Valsorda, draws conclusions of its own. They are its author's
reading. None of them is in the advisory, and the audit does not act on
them:

- that 256-bit elliptic curves such as P-256 and Curve25519 are likely
  broken or much weaker than believed;
- that the reason is a classical attack and not a quantum computer;
- that the list is aimed at P-256 by exclusion, and at X25519 by
  implication;
- that RSA and P-384 are acceptable for a while, as a stopgap.

For that reason the six rules are warnings, like every other algorithm that
is merely outside CNSA 2.0. No rule calls one of these algorithms broken.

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
- **LMS signing.** Only verification is provided. SP 800-208 requires key
  generation and signing to happen in hardware that tracks which one-time
  keys were used, and a software library cannot give that guarantee.
- **HSS and XMSS.** The multi-tree scheme HSS and the XMSS family are not
  implemented. Vendors report that CNSA 2.0 does not allow the multi-tree
  variants ([wolfSSL](https://www.wolfssl.com/cnsa-2-0-update-part-3-lms-and-xmss-2/),
  [Entrust](https://www.entrust.com/ro/blog/2024/05/nsa-announces-update-to-commercial-national-security-algorithm-suite-2-0-and-quantum-computing-faq)).
  We did not find that sentence in the NSA documents we read, so take it as
  unconfirmed.
- **Encrypted key files.** PKCS #8 files are read and written in the clear.

## Security

This package has not been reviewed by an independent party and is not
FIPS 140-3 validated. What can be shown today is that its output matches the
standards on every vector it was given, and that a timing measurement on one
machine found no dependence on secrets that holds from run to run, with a
few runs over the threshold that are listed below. That is necessary for
security, and
it is not sufficient.

### Project signals

These are facts you can check. Each one links to its evidence.

![Summary card for 1.5.0. Checked: 1,422 NIST ACVP cases, 1,566 Wycheproof cases, 99.8% line coverage, 0 runtime dependencies, OpenSSL interoperability, timing measured on 22 operations, decoders fuzzed with 40,000 inputs, 17 risks tracked. Not yet: independent audit, FIPS 140-3 validation, a physical phone, other processors, a second maintainer.](https://raw.githubusercontent.com/EduardoYamauchi/cnsa/main/doc/images/evidence-dark.png)

| Signal | What it means | Evidence |
| --- | --- | --- |
| NIST ACVP vectors | All 1422 cases pass: ML-KEM-1024, pure ML-DSA-87, SHA-384, SHA-512 and LMS verification | [`test/acvp`](test/acvp), run on every commit |
| NIST CAVP vectors | All 750 AES-256-GCM cases with a 96-bit nonce and a 128-bit tag pass | [`test/cavp`](test/cavp), run on every commit |
| Project Wycheproof | All 1566 cases pass. They are written to catch edge cases: malformed keys, forged tags, out-of-range values | [`test/wycheproof`](test/wycheproof), run on every commit |
| Independent implementation | Keys, key files, ciphertexts and signatures work with OpenSSL 3.6 in both directions | [`test/interop`](test/interop) |
| Timing measurement | A statistical test in the style of dudect, run ten times for 1.5.0 on 22 operations on an Apple M2 Max. ML-KEM reduction modulo q went over the threshold in 8 runs, and ML-DSA high and low bits in 1. In the ten runs for 1.4.0 the reduction went over it in 1 run. In the ten runs for 1.3.0 tag comparison went over it in 5 runs and three other cases in 1 run each. ML-DSA key generation varies with the seed, as FIPS 204 specifies. On Linux x64 runners one of them, PEM decoding of a private key, was flagged with the Base64 decoder of 1.0.0. With the decoder of 1.1.0 it was flagged once in 35 measurements, and again on an Intel Xeon 8370C runner on 2026-12-06, where the Base64 decoder alone was not flagged | [`tool/timing_check.dart`](tool/timing_check.dart), [Constant-timeness](#constant-timeness) |
| Fuzzing | About 40,000 damaged inputs reach the decoders on every commit, and none gets an undocumented reaction | [`test/fuzz`](test/fuzz), [Fuzzing](doc/SECURITY_REVIEW.md#fuzzing) |
| Phones | A Flutter app runs 25 checks on an iOS simulator and an Android emulator, the self-test of the package among them. Both pass | [`tool/flutter_check`](tool/flutter_check) |
| Line coverage | More than 99% of `lib/`. CI fails below 99% | [CI coverage job](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Platforms | The same tests pass on the Dart VM, JavaScript and WebAssembly, on the oldest supported SDK and the newest | [CI test matrix](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Supply chain | No runtime dependencies, and a test fails if one appears. Every GitHub Action is pinned to a commit hash and kept current by Dependabot | [`pubspec.yaml`](pubspec.yaml), [`test/pubspec_test.dart`](test/pubspec_test.dart), [`.github`](.github) |
| Releases | Published from CI with a short-lived OIDC token, behind a manual approval. No publishing secret is stored anywhere | [`publish.yml`](.github/workflows/publish.yml) |
| Repository health | OpenSSF Scorecard runs weekly and on every push | [Scorecard report](https://securityscorecards.dev/viewer/?uri=github.com/EduardoYamauchi/cnsa) |
| Vulnerability reports | Private reporting is enabled | [SECURITY.md](SECURITY.md) |
| API stability | The public API is pinned by a snapshot. CI fails when the source and the snapshot disagree | [`doc/public_api.txt`](doc/public_api.txt), [`tool/api_snapshot.dart`](tool/api_snapshot.dart) |
| Static analysis | Strict analyzer settings, zero warnings, every public member documented | [`analysis_options.yaml`](analysis_options.yaml) |
| No division on secrets | The ML-KEM and ML-DSA code contains no `%` or `~/`, the cause of KyberSlash. A test fails if one comes back | [`test/no_division_test.dart`](test/no_division_test.dart) |
| No secret table index | AES is bit-sliced and GHASH multiplies without tables | [`aes256.dart`](lib/src/internal/aes256.dart), [`ghash.dart`](lib/src/internal/ghash.dart) |
| Self-audit | The package passes its own CNSA 2.0 audit in CI | [CI analyze job](https://github.com/EduardoYamauchi/cnsa/actions/workflows/ci.yml) |
| Known risks | Tracked in the open, with severity and status | [Risk register](doc/SECURITY_REVIEW.md) |

Signals that are missing: an independent security audit, FIPS 140-3
validation, which a pure Dart library is unlikely to ever get, a release
build tested on a physical phone, and a second maintainer.

### Constant-timeness

Dart offers no way to guarantee constant-time execution, because the
compiler and the garbage collector decide what really runs. The source
avoids the leaks that are known for these algorithms:

- ML-KEM and ML-DSA never divide a secret value, and a test fails if a
  division operator comes back.
- No array is indexed by a secret. AES is bit-sliced and GHASH multiplies
  without tables.
- Tags are compared without stopping at the first difference, and ML-KEM
  selects the rejection secret with a mask.
- Base64 for PEM private keys is computed with arithmetic, not with a lookup
  table.

Reading the code is not enough, so the timing is also measured.
[`tool/timing_check.dart`](tool/timing_check.dart) is a statistical test in
the style of [dudect](https://eprint.iacr.org/2016/1123). It times an
operation on two classes of input that differ only in secret data and
compares the two with Welch's t-test.

![Dot plot of the t statistic of the timing check, ten runs per case for 1.5.0. 20 of the 22 secret-dependent cases stay below the threshold of 4.5 in every run. Two arithmetic cases go above it: ML-KEM reduction modulo q in 8 of 10 runs, up to 23.65, and ML-DSA high and low bits in 1, at 4.80. The sampling of the ML-DSA secret vectors is between 11 and 161. The control with an early exit is above 2000.](https://raw.githubusercontent.com/EduardoYamauchi/cnsa/main/doc/images/timing-dark.png)

| Operation | Classes | Result |
| --- | --- | --- |
| ML-KEM-1024 decapsulate | valid against tampered ciphertext | no difference found |
| ML-KEM-1024 decryption | one fixed key against random keys | no difference found |
| ML-KEM-1024 encryption | one fixed noise seed or message against random ones | no difference found |
| ML-KEM and ML-DSA reduction, NTT and rounding | zero or small against random | over 4.5 in 9 of 50 measurements: the ML-KEM reduction in 8 of 10, up to \|t\| 23.65, open |
| ML-DSA-87 public key from the secret vectors | one fixed key against random keys | no difference found |
| ML-DSA-87 signing attempt | one fixed key or mask against random ones | no difference found |
| SHA-512 and SHAKE256 | zero against random data | no difference found |
| PEM private key, decoding and encoding | zero against random keys | no difference found |
| AES-256 encryption and key expansion | zero against random | no difference found |
| GHASH multiplication | zero against random | no difference found |
| HMAC-SHA-384 and HKDF-SHA-384 | zero against random key or secret | no difference found |
| Tag comparison | first byte wrong against last byte wrong | no difference found |
| ML-DSA-87 sampling of the secret vectors | one fixed seed against random seeds | differs, as FIPS 204 specifies |
| Control: comparison with early exit | same classes | flagged, as it must be |

That was an ahead-of-time build of 1.5.0 with Dart 3.12 on an Apple M2 Max,
ten runs on 2026-12-11. The threshold is |t| = 4.5, the one dudect uses.
20 of the 22 cases whose classes differ only in secret data stayed under
it in every run, at 3.39 or less. **ML-KEM reduction modulo q went over it
in 8 of the 10 runs**, with |t| between 5.76 and 23.65 and a difference
between 0.058% and 0.131%, the all-zero class always faster. For 1.4.0 it
went over in 1 run of ten. ML-DSA high and low bits went over once, at
4.80 with a difference of 0.039%. The code these cases measure has not
changed since 1.2.0, so the reduction is an open finding that this
session repeated, not a change of 1.5.0. Its cause is not identified.
[Ten runs for 1.5.0](doc/SECURITY_REVIEW.md#ten-runs-for-150) has the
numbers, next to the runs for 1.3.0 and 1.4.0. The control was far above
the threshold in every run.

One case differs and is expected to. FIPS 204 samples the secret vectors of
an ML-DSA key by rejection, so the time of key generation depends on how
many candidates the seed made it discard: about 1% to 20% between one seed
and the average in these runs. The package follows the standard here.
[R-14](doc/SECURITY_REVIEW.md#r-14-key-generation-time-depends-on-the-seed)
says what that reveals as far as we can tell, and what is not confirmed.

The limits of this evidence:

- The table is one processor and one compiler. CI repeats the check on
  shared Linux x64 runners as an informational job, and with version 1.0.0
  it did not agree: PEM decoding of a private key was flagged in 7 runs
  out of 10, with the all-zero key about 0.37% slower on one processor
  model and about 0.21% faster on another. The difference was in the
  Base64 decoder, which multiplied by 0 or 1. Version 1.1.0 selects with
  masks. In 30 measurements on six processor models the decoder of 1.0.0
  was flagged 19 times. With the one of 1.1.0 Base64 decoding was flagged
  once and PEM decoding once, on different runners, and neither repeated.
  A later run on an Intel Xeon 8370C flagged it clearly. Version 1.1.1
  changed the Base64 encoder to masks as well, and it was flagged in four
  runs out of four on AMD processors, so 1.1.2 returns it to the code of
  1.1.0. The compiled code of the decoders has no branch on the key, and
  we have not identified what the processor does differently.
  [R-15](doc/SECURITY_REVIEW.md#r-15-pem-decoding-and-encoding-of-a-private-key-took-a-time-that-depended-on-the-key-on-x64)
  has every run. Nothing was measured under the JIT, in a browser or on a
  phone.
- Passing does not prove constant time. It says this number of samples could
  not tell the classes apart.
- ML-DSA-87 signing as a whole is not covered. Its rejection loop runs a
  different number of times for each signature by design, as FIPS 204
  describes, and the test cannot separate that from a leak. One accepted
  attempt of that loop is covered from the mask to the encoded signature,
  with a secret key and with a secret mask, and so are its building blocks.
  A rejected attempt, which stops early, is not measured on its own.
- LMS has no case. Verification uses public data only.
- Whether a comparison accepted or rejected is visible in its timing: about
  8% in a tight loop of comparisons. That outcome is public, because the
  caller sees an exception or a result. It is reported by the tool so nobody
  mistakes it for something else later.
- A result holds for one build. The accepted against rejected measurement
  went from no difference to 8% between two builds of the tool, while the
  comparison function itself had not changed. We have not identified the
  cause. This is why the tool stays in the repository and runs again before
  each release.

If an attacker can measure how long your private key operations take, treat
this package as best effort. The [risk register](doc/SECURITY_REVIEW.md)
lists the specific weaknesses and their status.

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
| NIST ACVP, ML-KEM-1024 | 80 cases: key generation, encapsulation, decapsulation with implicit rejection, both key checks |
| NIST ACVP, ML-DSA-87 | 160 cases: key generation, signing (hedged, deterministic, external mu), verification of valid and invalid signatures |
| NIST ACVP, SHA-384 and SHA-512 | 1166 cases: every byte-aligned functional case, the Monte Carlo test, and eight large data cases of 1 GiB to 8 GiB that run on request |
| NIST ACVP, LMS | 16 signature verification cases, 4 accepted and 12 rejected |
| NIST CAVP, AES-256-GCM | 750 cases with 96-bit nonces and 128-bit tags: 375 encryptions, and 375 decryptions of which 191 must be rejected |
| Wycheproof, AES-256-GCM | 66 cases with 96-bit nonces and 128-bit tags, 27 of them with a modified tag |
| Wycheproof, ML-KEM-1024 | 580 cases: key generation, encapsulation, decapsulation, invalid keys and ciphertexts |
| Wycheproof, ML-DSA-87 | 406 cases: signing, verification, invalid keys, and the PKCS #8 and SubjectPublicKeyInfo encodings |
| Wycheproof, HMAC-SHA-384 and HMAC-SHA-512 | 348 cases, among them truncated tags and modified tags that must not match |
| Wycheproof, HKDF-SHA-384 and HKDF-SHA-512 | 166 cases, among them requests for more than 255 blocks that must be refused |
| RFC 8554 and RFC 9858 | The six LMS test cases, with SHA-256 and SHAKE256 at both output lengths |
| OpenSSL 3.6 interoperability | ML-KEM-1024 and ML-DSA-87 in both directions, with and without context, and key files in all three private key forms |
| AES-256-GCM | GCM specification test cases 13 to 16, the FIPS 197 example, 50 cases compared with OpenSSL |
| SHA-384, SHA-512 | FIPS 180-4 examples, 25 input lengths compared with OpenSSL |
| HMAC, HKDF | Test case 2 of RFC 4231, ten key lengths and seven output lengths up to the maximum compared with OpenSSL, for both hashes |
| SHA-3, SHAKE | FIPS 202 example, 25 input lengths compared with OpenSSL |
| Fuzzing of the decoders | About 40,000 damaged inputs per run from a fixed seed: DER, PEM, Base64, key files, raw keys, ciphertexts, ML-DSA signatures, LMS keys and signatures, AES-GCM messages |

The ACVP vectors come from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit
`c719d09`, and the Wycheproof vectors from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit `c0cfeee`.
ACVP-Server publishes no AES-256-GCM sample, so the AES-256-GCM vectors
come from `gcmtestvectors.zip` of the
[NIST CAVP](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes),
the validation program that came before ACVP.
[`test/vectors/README.md`](test/vectors/README.md) says what was kept and
how to regenerate the files.

The vector and OpenSSL checks read files and run processes, so they run on
the Dart VM only. Everything else also runs in Chrome, compiled to
JavaScript and to WebAssembly. A portable known-answer test pins the output
of every ML-KEM-1024 and ML-DSA-87 operation, which shows that the web
builds produce the same bytes as the VM.

```sh
dart test                          # Dart VM, includes the vectors and OpenSSL
dart test -p chrome                # JavaScript
dart test -p chrome -c dart2wasm   # WebAssembly
CNSA_LARGE_DATA_TESTS=1 dart test test/acvp/sha2_acvp_test.dart   # about 6 minutes
dart -Dcnsa.fuzzScale=40 test/fuzz/decoder_fuzz_test.dart         # about 2 minutes
```

The fuzz tests damage valid inputs and feed them to every decoder. A decoder
may return a value or throw the exception its documentation names. Anything
else fails the test, and so does accepting an input that is not the one
valid encoding of the value it returned. The last command above runs
1.6 million inputs. It found no defect. The
[security review](doc/SECURITY_REVIEW.md#fuzzing) says how the fuzzer itself
was checked and what it does not cover.

[`tool/flutter_check`](tool/flutter_check) is a Flutter app that runs the
checks of `CnsaSelfTest.run()`, ten more known answers and six live
checks through the public API. With version 1.1, whose self-test had nine
checks, it passed on an
iPhone 17 Pro simulator with iOS 26.5 and on a Pixel 7 emulator with
Android 14. Both were debug builds. A release build on a physical phone has
not been tested yet.

The vector files are about 15 MB, so they live in the repository and are not
part of the published package. The tests that need them skip themselves when
the files are missing. The OpenSSL tests skip themselves when `openssl` 3.5
or later is not installed.

Node.js is not supported. In our test run `Random.secure()` from the Dart SDK
failed under Node 26, so anything that needs randomness does not work there.

## Speed

Measured on an Apple M2 Max with macOS 27.2.1 and Dart 3.12.0, compiled
ahead of time, on 2026-12-11 for 1.5.0. Each operation is timed call by
call for about one second. Lower is better. Other programs were open. The
same code, measured for 1.4.0 on 2026-12-07, was 7% to 10% faster, and
pointycastle was 3% to 8% slower now than then too, which points to the
state of the machine rather than to the package.

![Dot plot of time per operation on a log scale, CNSA 2.0 in this package next to P-384 and RSA-3072 in pointycastle, measured for 1.5.0.](https://raw.githubusercontent.com/EduardoYamauchi/cnsa/main/doc/images/speed-dark.png)

| Operation | Median | 5th to 95th percentile |
| --- | --- | --- |
| ML-KEM-1024 key generation | 0.52 ms | 0.52 to 0.53 ms |
| ML-KEM-1024 encapsulate | 0.53 ms | 0.53 to 0.55 ms |
| ML-KEM-1024 decapsulate | 0.63 ms | 0.63 to 0.66 ms |
| ML-DSA-87 key generation | 2.34 ms | 2.26 to 2.37 ms |
| ML-DSA-87 sign | 3.83 ms | 2.73 to 8.43 ms |
| ML-DSA-87 verify | 2.35 ms | 2.26 to 2.39 ms |
| LMS verify, SHA-256/192, H5, W8 | 2.38 ms | 2.33 to 2.45 ms |
| AES-256-GCM seal, 1 MiB | 60.2 ms | 59.1 to 60.7 ms |
| AES-256-GCM open, 1 MiB | 60.4 ms | 59.1 to 60.7 ms |
| SHA-384, 1 MiB | 12.34 ms | 12.31 to 12.43 ms |
| SHA-512, 1 MiB | 12.34 ms | 12.31 to 12.43 ms |
| ML-KEM-1024 private key from PEM | 0.51 ms | 0.51 to 0.52 ms |

ML-DSA signing has a wide spread because the algorithm retries until a
candidate signature is safe to publish.

GHASH became slower in 1.2.0 to fix risk R-17. The code of 1.1.3 sealed
and opened 1 MiB in 39.0 ms on the same machine. Two faster versions were
tried for 1.3.0 and left out, see R-17 in
[`doc/SECURITY_REVIEW.md`](doc/SECURITY_REVIEW.md).

For scale, here are the classical algorithms that CNSA 2.0 replaces, in pure
Dart with [pointycastle](https://pub.dev/packages/pointycastle) 4.0.0 on the
same machine and compiler. See [`benchmark/baseline`](benchmark/baseline).

| Job | CNSA 2.0, this package | CNSA 1.0, pointycastle |
| --- | --- | --- |
| Key establishment, sender | ML-KEM-1024 encapsulate, 0.53 ms | ECDH P-384 shared secret, 9.39 ms |
| Key generation | ML-KEM-1024, 0.52 ms | P-384, 9.29 ms. RSA-3072, 515 ms |
| Sign | ML-DSA-87, 3.83 ms | ECDSA P-384, 9.58 ms. RSA-3072, 4.10 ms |
| Verify | ML-DSA-87, 2.35 ms | ECDSA P-384, 14.51 ms. RSA-3072, 0.29 ms |

RSA key generation searches for random primes, so its time varies a lot
from one key to the next: 191 to 960 ms between the 5th and 95th
percentile.

A native library is much faster than either. OpenSSL 3.6.5 on the same
machine takes 0.027 ms to encapsulate with ML-KEM-1024 and 0.59 ms to sign
with ML-DSA-87, between 6 and 20 times faster than this package, and it
encrypts 1 MiB with AES-256-GCM in about 0.12 ms. The AES here is bit-sliced
to avoid secret table lookups, which costs speed. If you encrypt large
amounts of data, measure first.

Run it yourself:

```sh
dart compile exe benchmark/benchmark.dart -o /tmp/cnsa_benchmark
/tmp/cnsa_benchmark          # add --json for machine-readable output
```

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
- No table is indexed by a secret. AES is bit-sliced: the state is eight
  words, one per bit position, and the S-box is a fixed circuit of AND and
  XOR. GHASH builds its products from shifts, masks and XOR. Up to 1.1.3
  it used integer multiplications, which took a time that depended on the
  data on some AMD processors
  ([R-17](doc/SECURITY_REVIEW.md#r-17-ghash-multiplication-took-a-time-that-depended-on-the-block-on-amd-epyc-processors)).
- Constants are computed, not typed. The NTT roots are derived from their
  definitions when the library loads.
- Keys are raw bytes in the core API. ASN.1, DER and PEM live in one file at
  the edge, with a strict decoder.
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
- [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final), Recommendation for Stateful Hash-Based Signature Schemes
- [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554), Leighton-Micali Hash-Based Signatures
- [RFC 9858](https://www.rfc-editor.org/rfc/rfc9858), Additional Parameter Sets for HSS/LMS Hash-Based Signatures
- [RFC 9935](https://www.rfc-editor.org/rfc/rfc9935), algorithm identifiers and key formats for ML-KEM in X.509
- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881), algorithm identifiers and key formats for ML-DSA in X.509
- [Project Wycheproof](https://github.com/C2SP/wycheproof), test vectors for edge cases
- [Dude, is my code constant time?](https://eprint.iacr.org/2016/1123), Reparaz, Balasch and Verbauwhede
- [RFC 9151](https://www.rfc-editor.org/rfc/rfc9151), CNSA 1.0 profile for TLS, for the thresholds of the inventory rules
- [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253), [RFC 2409](https://www.rfc-editor.org/rfc/rfc2409), [RFC 3526](https://www.rfc-editor.org/rfc/rfc3526), [RFC 5114](https://www.rfc-editor.org/rfc/rfc5114) and [RFC 7919](https://www.rfc-editor.org/rfc/rfc7919), for the sizes of the named Diffie-Hellman groups
- [CycloneDX 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json), for the bill of materials of the audit command
- [Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), NSA Cybersecurity Advisory PP-26-4956, version 1.0, December 2026, for the inventory rules
- [What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/), Filippo Valsorda, 2 December 2026. A commentary on that advisory, which the inventory rules followed until 1.2.0

## API stability

The package follows semantic versioning. From 1.0.0 the public API is
stable: a breaking change needs a new major version, and the changelog says
so when it happens.

[`doc/public_api.txt`](doc/public_api.txt) lists every public class, method
and constant with its signature. CI compares it with the source on every
commit, so the API cannot change without an edit of that file showing up in
review.

The snapshot also pins what scripts rely on in the audit command: the rule
identifiers, the severities and the fields of the JSON report, with and
without the inventory. Later versions may add rules and fields.

These decisions are part of the stable API:

- Keys, ciphertexts and signatures are `Uint8List` values in the encodings
  of FIPS 203 and FIPS 204. That is what the standards define, what the test
  vectors use and what protocols put on the wire.
- Standard key files are a conversion at the edge, in `MlKem1024KeyCodec`
  and `MlDsa87KeyCodec`. Adding a format later does not change the core API.
- A key pair keeps its seed, and private key files are written as seeds.
- There is no runtime choice of algorithm or parameter set.
- `CnsaException` is `sealed`, so callers can switch over every exception.
  A new exception type would be a breaking change.
- `Aes256Gcm.seal` returns the ciphertext followed by the tag as one value.
  `Aes256Gcm.sealMessage` also picks the nonce and puts it in front.

No independent review has looked at the package yet. If one asks for a
change that breaks the API, that change will come as a new major version.

## Contributing

Bug reports and reviews are welcome, especially from people who know this
field. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs before it
can be merged. Please report security problems privately as described in
[SECURITY.md](SECURITY.md).

The project has one maintainer today. A second one is welcome, and review of
the cryptographic code by someone outside the project is the most useful
contribution there is.

## License

[Apache License 2.0](LICENSE).

This project is not affiliated with or endorsed by the NSA or NIST.
