// Fuzzing of every decoder of the package.
//
// Each test starts from a valid input, damages it with a random generator
// of fixed seed and feeds the result to a decoder. A decoder may react in
// two ways only: return a value, or throw the exception its documentation
// names. A RangeError, a TypeError, a FormatException that escapes, a hang
// or a forged acceptance fails the test.
//
// Where the format has one valid encoding per value, an accepted input is
// also compared with that encoding, so a decoder that lets extra or
// altered bytes through fails as well.
//
// The default run feeds about 40,000 inputs and takes a few seconds. A
// longer one multiplies every count:
//
//   dart -Dcnsa.fuzzScale=50 test/fuzz/decoder_fuzz_test.dart
//
// The parameter sets of LMS carry the name of their hash function.
// cnsa-audit: ignore-file

import 'dart:convert' as convert;
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/internal/base64.dart';
import 'package:cnsa/src/internal/der.dart';
import 'package:cnsa/src/internal/pem.dart';
import 'package:test/test.dart';

import '../support/fuzz.dart';
import '../support/hex.dart';
import '../support/lms_vectors.dart';

const _kemOid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
const _dsaOid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// A PKCS #8 structure that carries both the seed and the expanded key.
Uint8List _pkcs8WithBoth(List<int> oid, Uint8List seed, Uint8List expanded) =>
    derEncode(derSequence, [
      derEncode(derInteger, [
        [0],
      ]),
      derEncode(derSequence, [
        derEncode(derObjectIdentifier, [oid]),
      ]),
      derEncode(derOctetString, [
        derEncode(derSequence, [
          derEncode(derOctetString, [seed]),
          derEncode(derOctetString, [expanded]),
        ]),
      ]),
    ]);

bool _isInvalidKey(Object error) => error is InvalidKeyException;

/// Whether every 12-bit coefficient of an ML-KEM-1024 encapsulation key is
/// below the modulus 3329, written out independently of the library
/// (FIPS 203, section 7.2, modulus check).
bool _isReducedEncapsulationKey(Uint8List key) {
  if (key.length != 1568) return false;
  for (var i = 0; i < 1536; i += 3) {
    final low = key[i] | ((key[i + 1] & 0x0f) << 8);
    final high = (key[i + 1] >> 4) | (key[i + 2] << 4);
    if (low >= 3329 || high >= 3329) return false;
  }
  return true;
}

/// Whether an ML-DSA-87 private key has the right length and every
/// coefficient of its secret vectors is in `[-2, 2]`, written out
/// independently of the library (FIPS 204, algorithm 25).
///
/// The 15 secret polynomials start after the 128 bytes of seeds and hash
/// and take 96 bytes each. A coefficient is three bits that hold
/// `2 - coefficient`, so three bytes hold eight of them.
bool _hasSecretsInRange(Uint8List privateKey) {
  if (privateKey.length != 4896) return false;
  for (var i = 128; i < 128 + 15 * 96; i += 3) {
    final group =
        privateKey[i] | (privateKey[i + 1] << 8) | (privateKey[i + 2] << 16);
    for (var shift = 0; shift < 24; shift += 3) {
      if ((group >> shift) & 7 > 4) return false;
    }
  }
  return true;
}

/// Whether [key] is a well-formed LMS public key, written out independently
/// of the library: two known type codes from the same block of the
/// registries, then a 16-byte identifier and a root of the block's hash
/// length (RFC 8554, section 5.3, RFC 9858 and SP 800-208, section 4).
bool _isWellFormedLmsKey(Uint8List key) {
  if (key.length < 8) return false;
  final view = ByteData.sublistView(key);
  final treeType = view.getUint32(0);
  final oneTimeType = view.getUint32(4);
  if (treeType < 0x05 || treeType > 0x18) return false;
  if (oneTimeType < 0x01 || oneTimeType > 0x10) return false;
  // Blocks, in both registries: SHA-256 with 32 and with 24 bytes, then
  // SHAKE256 with 32 and with 24 bytes. A block is five tree heights or
  // four Winternitz widths.
  final treeBlock = (treeType - 0x05) ~/ 5;
  final oneTimeBlock = (oneTimeType - 0x01) ~/ 4;
  if (treeBlock != oneTimeBlock) return false;
  return key.length == 24 + (treeBlock.isEven ? 32 : 24);
}

/// A random hint section of an ML-DSA-87 signature: 75 positions followed
/// by one running total for each of the 8 polynomials (FIPS 204,
/// algorithm 20).
///
/// Mutating a real signature rarely gets past the first checks of the
/// decoder, because the unused positions are zero. This generator writes
/// sections that look right instead: increasing runs of positions, totals
/// that are consistent, off by a little or far too large, and ramps that
/// keep increasing across the whole section. One section in four is the
/// [real] one with two positions of a polynomial exchanged, which names the
/// same hints in an order the standard forbids.
Uint8List _randomHints(FuzzRandom random, Uint8List real) {
  final hints = Uint8List(83);
  if (random.oneIn(4)) {
    hints.setAll(0, real);
    final polynomial = random.below(8);
    final start = polynomial == 0 ? 0 : real[74 + polynomial];
    final count = real[75 + polynomial] - start;
    if (count >= 2) {
      final first = start + random.below(count - 1);
      final second = first + 1 + random.below(start + count - first - 1);
      hints[first] = real[second];
      hints[second] = real[first];
    }
    return hints;
  }
  if (random.oneIn(4)) {
    var value = random.below(4);
    for (var i = 0; i < hints.length; i++) {
      hints[i] = value & 0xff;
      value += 1 + random.below(3);
    }
    return hints;
  }
  var used = 0;
  for (var polynomial = 0; polynomial < 8; polynomial++) {
    final count = random.below(random.oneIn(3) ? 30 : 12);
    var position = random.below(8);
    for (var i = 0; i < count && used < 75; i++) {
      hints[used++] = position & 0xff;
      position += random.oneIn(16) ? 0 : 1 + random.below(12);
    }
    hints[75 + polynomial] = switch (random.below(12)) {
      0 => used + 1,
      1 => (used - 1) & 0xff,
      2 => 76 + random.below(180),
      _ => used,
    };
  }
  if (random.oneIn(6)) {
    hints[used + random.below(83 - used)] = random.below(256);
  }
  return hints;
}

bool _isFormat(Object error) => error is FormatException;

bool _sameBytes(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// Walks every element of [data] and of the sequences inside it.
int _walkDer(Uint8List data, [int depth = 0]) {
  final reader = DerReader(data);
  var elements = 0;
  while (!reader.isAtEnd) {
    final tag = reader.nextTag!;
    final content = reader.read(tag, 'The element');
    elements++;
    if (content.length > data.length) {
      throw StateError('An element is longer than the data that holds it');
    }
    if (tag == derSequence && depth < 8) {
      elements += _walkDer(content, depth + 1);
    }
  }
  reader.expectEnd('the data');
  return elements;
}

void main() {
  final kem = MlKem1024.keyPairFromSeed(pattern(64, 1));
  final dsa = MlDsa87.keyPairFromSeed(pattern(32, 2));
  final kemWithoutSeed = MlKem1024.keyPairFromDecapsulationKey(
    kem.decapsulationKey,
  );
  final dsaWithoutSeed = MlDsa87.keyPairFromPrivateKey(dsa.privateKey);

  void expectAcceptedAndRejected(FuzzTally tally) {
    expect(tally.accepted, greaterThan(0), reason: 'No input was accepted');
    expect(tally.rejected, greaterThan(0), reason: 'No input was rejected');
  }

  void expectAllRejected(FuzzTally tally) {
    expect(tally.accepted, 0);
    expect(tally.rejected, greaterThan(0));
  }

  group('the generator', () {
    test('gives the same sequence everywhere', () {
      final random = FuzzRandom(1);
      expect(
        [for (var i = 0; i < 4; i++) random.nextUint32()],
        [270369, 67634689, 2647435461, 307599695],
      );
    });

    test('never returns the input unchanged', () {
      final random = FuzzRandom(7);
      final valid = pattern(48, 3);
      for (var i = 0; i < 2000; i++) {
        expect(mutateBytes(random, valid), isNot(valid));
        expect(mutateText(random, 'cnsa'), isNot('cnsa'));
      }
      expect(mutateBytes(random, Uint8List(0)), isNotEmpty);
    });

    test('edits DER structures only', () {
      expect(
        () => mutateDerStructure(FuzzRandom(1), Uint8List.fromList([0x30])),
        throwsArgumentError,
      );
    });

    test('rejects a zero seed', () {
      expect(() => FuzzRandom(0), throwsArgumentError);
    });
  });

  group('DER reader', () {
    final structures = [
      MlKem1024KeyCodec.privateKeyToDer(kem),
      MlKem1024KeyCodec.publicKeyToDer(kem.encapsulationKey),
      _pkcs8WithBoth(_dsaOid, dsa.seed!, Uint8List(40)),
    ];

    fuzzTest(
      'reports every malformed structure as a FormatException',
      seed: 0x0d0e0001,
      rounds: 6000,
      round: (random, tally) {
        final valid = structures[random.below(structures.length)];
        final input = random.oneIn(2)
            ? mutateDerStructure(random, valid)
            : mutateBytes(random, valid, focusLength: 48);
        tally.run(input, () => _walkDer(input), _isFormat);
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('Base64', () {
    fuzzTest(
      'decodes only what the encoder writes',
      seed: 0x0b640001,
      rounds: 6000,
      round: (random, tally) {
        final bytes = random.bytes(random.below(40));
        final encoded = base64Encode(bytes);
        expect(encoded, convert.base64.encode(bytes));
        expect(base64Decode(encoded), bytes);

        // A strict decoder accepts one text per byte string, so whatever it
        // accepts must encode back to the same text.
        final text = mutateText(random, encoded);
        final decoded = tally.run(text, () => base64Decode(text), _isFormat);
        if (decoded != null) {
          expect(base64Encode(decoded), text, reason: describeFuzzInput(text));
        }
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('PEM armor', () {
    final blocks = [
      pemEncode('PUBLIC KEY', pattern(100, 5)),
      pemEncode('PRIVATE KEY', pattern(31, 6)),
      pemEncode('PUBLIC KEY', Uint8List(0)),
    ];

    fuzzTest(
      'reports every malformed block as a FormatException',
      seed: 0x0e0a0001,
      rounds: 4000,
      round: (random, tally) {
        final text = mutateText(random, blocks[random.below(blocks.length)]);
        final label = random.oneIn(4) ? 'PRIVATE KEY' : 'PUBLIC KEY';
        tally.run(text, () => pemDecode(label, text), _isFormat);
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('ML-KEM-1024 key files', () {
    final publicDer = MlKem1024KeyCodec.publicKeyToDer(kem.encapsulationKey);
    final privateDer = [
      MlKem1024KeyCodec.privateKeyToDer(kem),
      MlKem1024KeyCodec.privateKeyToDer(kemWithoutSeed),
      _pkcs8WithBoth(_kemOid, kem.seed!, kem.decapsulationKey),
    ];

    fuzzTest(
      'public key from DER',
      seed: 0x4b450001,
      rounds: 2000,
      round: (random, tally) {
        final input = random.oneIn(3)
            ? mutateDerStructure(random, publicDer)
            : mutateBytes(random, publicDer, focusLength: 32);
        final key = tally.run(
          input,
          () => MlKem1024KeyCodec.publicKeyFromDer(input),
          _isInvalidKey,
        );
        // DER has one encoding per key, so an accepted input is that one.
        if (key != null) {
          expect(MlKem1024KeyCodec.publicKeyToDer(key), input);
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'private key from DER, in its three formats',
      seed: 0x4b450002,
      rounds: 1500,
      round: (random, tally) {
        final valid = privateDer[random.below(privateDer.length)];
        final input = random.oneIn(2)
            ? mutateDerStructure(random, valid)
            : mutateBytes(random, valid, focusLength: 100);
        final keyPair = tally.run(
          input,
          () => MlKem1024KeyCodec.privateKeyFromDer(input),
          _isInvalidKey,
        );
        if (keyPair != null) {
          final seed = keyPair.seed;
          expect(
            input,
            anyOf([
              MlKem1024KeyCodec.privateKeyToDer(keyPair),
              if (seed != null)
                _pkcs8WithBoth(_kemOid, seed, keyPair.decapsulationKey),
            ]),
            reason: 'Accepted an encoding that is not DER',
          );
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'public key from PEM',
      seed: 0x4b450003,
      rounds: 1000,
      round: (random, tally) {
        final text = mutateText(
          random,
          MlKem1024KeyCodec.publicKeyToPem(kem.encapsulationKey),
        );
        tally.run(
          text,
          () => MlKem1024KeyCodec.publicKeyFromPem(text),
          _isInvalidKey,
        );
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'private key from PEM',
      seed: 0x4b450004,
      rounds: 600,
      round: (random, tally) {
        final text = mutateText(random, MlKem1024KeyCodec.privateKeyToPem(kem));
        tally.run(
          text,
          () => MlKem1024KeyCodec.privateKeyFromPem(text),
          _isInvalidKey,
        );
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('ML-DSA-87 key files', () {
    final publicDer = MlDsa87KeyCodec.publicKeyToDer(dsa.publicKey);
    final privateDer = [
      MlDsa87KeyCodec.privateKeyToDer(dsa),
      MlDsa87KeyCodec.privateKeyToDer(dsaWithoutSeed),
      _pkcs8WithBoth(_dsaOid, dsa.seed!, dsa.privateKey),
    ];

    fuzzTest(
      'public key from DER',
      seed: 0x44530001,
      rounds: 2000,
      round: (random, tally) {
        final input = random.oneIn(3)
            ? mutateDerStructure(random, publicDer)
            : mutateBytes(random, publicDer, focusLength: 32);
        final key = tally.run(
          input,
          () => MlDsa87KeyCodec.publicKeyFromDer(input),
          _isInvalidKey,
        );
        if (key != null) {
          expect(MlDsa87KeyCodec.publicKeyToDer(key), input);
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'private key from DER, in its three formats',
      seed: 0x44530002,
      rounds: 900,
      round: (random, tally) {
        final valid = privateDer[random.below(privateDer.length)];
        final input = random.oneIn(2)
            ? mutateDerStructure(random, valid)
            : mutateBytes(random, valid, focusLength: 100);
        final keyPair = tally.run(
          input,
          () => MlDsa87KeyCodec.privateKeyFromDer(input),
          _isInvalidKey,
        );
        if (keyPair != null) {
          final seed = keyPair.seed;
          expect(
            input,
            anyOf([
              MlDsa87KeyCodec.privateKeyToDer(keyPair),
              if (seed != null)
                _pkcs8WithBoth(_dsaOid, seed, keyPair.privateKey),
            ]),
            reason: 'Accepted an encoding that is not DER',
          );
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'public key from PEM',
      seed: 0x44530003,
      rounds: 1000,
      round: (random, tally) {
        final text = mutateText(
          random,
          MlDsa87KeyCodec.publicKeyToPem(dsa.publicKey),
        );
        tally.run(
          text,
          () => MlDsa87KeyCodec.publicKeyFromPem(text),
          _isInvalidKey,
        );
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'private key from PEM',
      seed: 0x44530004,
      rounds: 400,
      round: (random, tally) {
        final text = mutateText(random, MlDsa87KeyCodec.privateKeyToPem(dsa));
        tally.run(
          text,
          () => MlDsa87KeyCodec.privateKeyFromPem(text),
          _isInvalidKey,
        );
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('ML-KEM-1024 raw keys and ciphertexts', () {
    fuzzTest(
      'key pair from a decapsulation key',
      seed: 0x4b450005,
      rounds: 1000,
      round: (random, tally) {
        // The last 32 bytes are the implicit rejection value, which no
        // check can tell from another one. Damage there is accepted, and
        // damage anywhere else must not be.
        final input = mutateBytes(
          random,
          kem.decapsulationKey,
          focusStart: 3136,
          focusLength: 32,
        );
        final keyPair = tally.run(
          input,
          () => MlKem1024.keyPairFromDecapsulationKey(input),
          _isInvalidKey,
        );
        if (keyPair != null) {
          expect(
            input.sublist(0, 3136),
            kem.decapsulationKey.sublist(0, 3136),
            reason: describeFuzzInput(input),
          );
          expect(keyPair.decapsulationKey, input);
          expect(keyPair.encapsulationKey, kem.encapsulationKey);
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'encapsulation to a damaged key',
      seed: 0x4b450006,
      rounds: 1000,
      round: (random, tally) {
        final input = mutateBytes(random, kem.encapsulationKey);
        final sent = tally.run(
          input,
          () => MlKem1024.encapsulate(input),
          _isInvalidKey,
        );
        expect(
          sent != null,
          _isReducedEncapsulationKey(input),
          reason: describeFuzzInput(input),
        );
        if (sent != null) {
          expect(sent.ciphertext, hasLength(1568));
          expect(sent.sharedSecret, hasLength(32));
        }
      },
      check: expectAcceptedAndRejected,
    );

    final sent = MlKem1024.encapsulate(kem.encapsulationKey);

    fuzzTest(
      'decapsulation with a damaged key',
      seed: 0x4b450008,
      rounds: 800,
      round: (random, tally) {
        final input = mutateBytes(random, kem.decapsulationKey);
        final secret = tally.run(
          input,
          () => MlKem1024.decapsulate(input, sent.ciphertext),
          _isInvalidKey,
        );
        // FIPS 203, section 7.3: the key carries a hash of the
        // encapsulation key inside it. Decapsulation checks the length and
        // that hash, and nothing else can be checked without the seed.
        expect(
          secret != null,
          input.length == 3168 &&
              _sameBytes(
                input.sublist(1536, 3136),
                kem.decapsulationKey.sublist(1536, 3136),
              ),
          reason: describeFuzzInput(input),
        );
        if (secret != null) expect(secret, hasLength(32));
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'decapsulation of a damaged ciphertext',
      seed: 0x4b450007,
      rounds: 1000,
      round: (random, tally) {
        final input = mutateBytes(random, sent.ciphertext);
        final secret = tally.run(
          input,
          () => MlKem1024.decapsulate(kem.decapsulationKey, input),
          (error) => error is InvalidCiphertextException,
        );
        // FIPS 203, algorithm 18: a ciphertext that was not produced for
        // this key yields a secret unrelated to the real one.
        if (secret != null) {
          expect(secret, hasLength(32));
          expect(secret, isNot(sent.sharedSecret));
        }
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('ML-DSA-87 raw keys and signatures', () {
    final message = pattern(57, 9);
    final signature = MlDsa87.sign(
      dsa.privateKey,
      message,
      deterministic: true,
    );
    // The hints are the last 83 bytes of a signature: 75 positions and one
    // running total for each of the 8 polynomials.
    const hintLength = 83;

    test('the signature under test verifies', () {
      expect(MlDsa87.verify(dsa.publicKey, message, signature), isTrue);
    });

    fuzzTest(
      'verification of a damaged signature is false',
      seed: 0x44530005,
      rounds: 1500,
      round: (random, tally) {
        final input = mutateBytes(
          random,
          signature,
          focusStart: signature.length - hintLength,
          focusLength: hintLength,
        );
        final isValid = tally.run<bool>(
          input,
          () => MlDsa87.verify(dsa.publicKey, message, input),
          (_) => false,
        );
        expect(isValid, isFalse, reason: describeFuzzInput(input));
      },
    );

    fuzzTest(
      'verification of a signature with generated hints is false',
      seed: 0x44530009,
      rounds: 800,
      round: (random, tally) {
        final hintOffset = signature.length - hintLength;
        final input = Uint8List.fromList(signature)
          ..setAll(
            hintOffset,
            _randomHints(random, signature.sublist(hintOffset)),
          );
        final isValid = tally.run<bool>(
          input,
          () => MlDsa87.verify(dsa.publicKey, message, input),
          (_) => false,
        );
        // The generator returns the real hints when the polynomial it
        // picked has fewer than two of them.
        expect(
          isValid,
          equals(_sameBytes(input, signature)),
          reason: describeFuzzInput(input),
        );
      },
    );

    fuzzTest(
      'verification under a damaged public key is false',
      seed: 0x44530006,
      rounds: 400,
      round: (random, tally) {
        final input = mutateBytes(random, dsa.publicKey);
        final isValid = tally.run<bool>(
          input,
          () => MlDsa87.verify(input, message, signature),
          _isInvalidKey,
        );
        if (isValid != null) {
          expect(isValid, isFalse, reason: describeFuzzInput(input));
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'key pair from a private key',
      seed: 0x44530007,
      rounds: 500,
      round: (random, tally) {
        // Bytes 32 to 63 are the signing seed, which no check can tell
        // from another one. Damage there is accepted, and damage anywhere
        // else must not be.
        final input = mutateBytes(
          random,
          dsa.privateKey,
          focusStart: 32,
          focusLength: 32,
        );
        final keyPair = tally.run(
          input,
          () => MlDsa87.keyPairFromPrivateKey(input),
          _isInvalidKey,
        );
        if (keyPair != null) {
          expect(input.sublist(0, 32), dsa.privateKey.sublist(0, 32));
          expect(
            input.sublist(64),
            dsa.privateKey.sublist(64),
            reason: describeFuzzInput(input),
          );
          expect(keyPair.privateKey, input);
          expect(keyPair.publicKey, dsa.publicKey);
        }
      },
      check: expectAcceptedAndRejected,
    );

    fuzzTest(
      'signing with a damaged private key',
      seed: 0x44530008,
      rounds: 200,
      round: (random, tally) {
        final input = mutateBytes(random, dsa.privateKey);
        final signed = tally.run(
          input,
          () => MlDsa87.sign(input, message, deterministic: true),
          _isInvalidKey,
        );
        // Signing does not recompute the public key. It refuses a key of
        // the wrong length or with a secret coefficient out of range.
        expect(
          signed != null,
          _hasSecretsInRange(input),
          reason: describeFuzzInput(input),
        );
        if (signed != null) expect(signed, hasLength(4627));
      },
      check: expectAcceptedAndRejected,
    );
  });

  group('LMS', () {
    // Single-level cases: the LMS key and signature follow a four-byte HSS
    // prefix. Case 4 is SHA-256/192 with W4, case 2 is SHAKE256/192 with W8.
    for (final (name, rounds) in [
      ('RFC 9858 appendix A, test case 4', 1500),
      ('RFC 9858 appendix A, test case 2', 150),
    ]) {
      final testCase = hssTestCases.singleWhere((c) => c.name == name);
      final publicKey = hexDecode(testCase.publicKey).sublist(4);
      final message = hexDecode(testCase.message);
      final signature = hexDecode(testCase.signature).sublist(4);

      test('$name verifies', () {
        expect(Lms.verify(publicKey, message, signature), isTrue);
      });

      fuzzTest(
        '$name: a damaged signature is false',
        seed: 0x4c4d0001 + rounds,
        rounds: rounds,
        round: (random, tally) {
          // The first 8 bytes are the leaf number and the LM-OTS type.
          final input = mutateBytes(random, signature, focusLength: 8);
          final isValid = tally.run<bool>(
            input,
            () => Lms.verify(publicKey, message, input),
            (_) => false,
          );
          expect(isValid, isFalse, reason: describeFuzzInput(input));
        },
      );

      fuzzTest(
        '$name: a damaged public key is false or rejected',
        seed: 0x4c4d0002 + rounds,
        rounds: rounds,
        round: (random, tally) {
          // The first 8 bytes are the two type codes. One key in three
          // gets a random pair of codes from around the registered ranges
          // and a root of 24 bytes, 32 bytes or a random length.
          final Uint8List input;
          if (random.oneIn(3)) {
            final rootLength = [24, 32, random.below(40)][random.below(3)];
            input = Uint8List(24 + rootLength)
              ..setAll(8, random.bytes(16 + rootLength));
            ByteData.sublistView(input)
              ..setUint32(0, 3 + random.below(0x18))
              ..setUint32(4, random.below(0x13));
          } else {
            input = mutateBytes(random, publicKey, focusLength: 8);
          }
          final isValid = tally.run<bool>(
            input,
            () => Lms.verify(input, message, signature),
            _isInvalidKey,
          );
          expect(
            isValid != null,
            _isWellFormedLmsKey(input),
            reason: describeFuzzInput(input),
          );
          if (isValid != null) {
            expect(isValid, isFalse, reason: describeFuzzInput(input));
          }
        },
        check: expectAcceptedAndRejected,
      );
    }
  });

  group('AES-256-GCM', () {
    final cipher = Aes256Gcm(pattern(32, 11));
    final nonce = pattern(12, 12);
    final associatedData = pattern(20, 13);
    final sealed = cipher.seal(
      nonce: nonce,
      plaintext: pattern(70, 14),
      associatedData: associatedData,
    );

    fuzzTest(
      'a damaged message never opens',
      seed: 0x0a650001,
      rounds: 2000,
      round: (random, tally) {
        final input = mutateBytes(
          random,
          sealed,
          focusStart: sealed.length - 16,
          focusLength: 16,
        );
        tally.run(
          input,
          () => cipher.open(
            nonce: nonce,
            ciphertext: input,
            associatedData: associatedData,
          ),
          (error) => error is AuthenticationException,
        );
      },
      check: expectAllRejected,
    );

    final message = cipher.sealMessage(
      plaintext: pattern(70, 14),
      associatedData: associatedData,
    );

    fuzzTest(
      'a damaged message with its nonce in front never opens',
      seed: 0x0a650002,
      rounds: 2000,
      round: (random, tally) {
        final input = mutateBytes(random, message, focusLength: 12);
        tally.run(
          input,
          () => cipher.openMessage(
            message: input,
            associatedData: associatedData,
          ),
          (error) => error is AuthenticationException,
        );
      },
      check: expectAllRejected,
    );
  });
}
