import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/internal/der.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// `id-alg-ml-kem-1024` and `id-ml-dsa-87` as DER content bytes.
const _kemOid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];
const _dsaOid = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

Uint8List _algorithm(List<int> oid, [List<int> parameters = const []]) =>
    derEncode(derSequence, [
      derEncode(derObjectIdentifier, [oid]),
      parameters,
    ]);

/// Builds a PKCS #8 structure around the already encoded private key
/// [choice].
Uint8List _pkcs8(List<int> oid, List<int> choice, {int version = 0}) =>
    derEncode(derSequence, [
      derEncode(derInteger, [
        [version],
      ]),
      _algorithm(oid),
      derEncode(derOctetString, [choice]),
    ]);

Uint8List _spki(List<int> oid, List<int> key, {int unusedBits = 0}) =>
    derEncode(derSequence, [
      _algorithm(oid),
      derEncode(derBitString, [
        [unusedBits],
        key,
      ]),
    ]);

Matcher get _throwsInvalidKey => throwsA(isA<InvalidKeyException>());

void main() {
  final kem = MlKem1024.keyPairFromSeed(pattern(64, 1));
  final dsa = MlDsa87.keyPairFromSeed(pattern(32, 2));

  group('key pairs keep track of their seed', () {
    test('ML-KEM-1024', () {
      expect(kem.seed, pattern(64, 1));
      expect(MlKem1024.generateKeyPair().seed, hasLength(64));

      final rebuilt = MlKem1024.keyPairFromDecapsulationKey(
        kem.decapsulationKey,
      );
      expect(rebuilt.seed, isNull);
      expect(rebuilt.encapsulationKey, kem.encapsulationKey);
      expect(rebuilt.decapsulationKey, kem.decapsulationKey);
    });

    test('ML-DSA-87', () {
      expect(dsa.seed, pattern(32, 2));
      expect(MlDsa87.generateKeyPair().seed, hasLength(32));

      final rebuilt = MlDsa87.keyPairFromPrivateKey(dsa.privateKey);
      expect(rebuilt.seed, isNull);
      expect(rebuilt.publicKey, dsa.publicKey);
      expect(rebuilt.privateKey, dsa.privateKey);
    });

    test('the seed is a copy of the input', () {
      final seed = pattern(32, 2);
      final keyPair = MlDsa87.keyPairFromSeed(seed);
      seed[0] ^= 0xff;
      expect(keyPair.seed, pattern(32, 2));
    });
  });

  group('MlKem1024.keyPairFromDecapsulationKey', () {
    test('rejects a key of the wrong length', () {
      expect(
        () => MlKem1024.keyPairFromDecapsulationKey(
          kem.decapsulationKey.sublist(1),
        ),
        _throwsInvalidKey,
      );
    });

    test('rejects a key whose stored hash does not match', () {
      final key = Uint8List.fromList(kem.decapsulationKey);
      key[1536 + 1568] ^= 1;
      expect(
        () => MlKem1024.keyPairFromDecapsulationKey(key),
        _throwsInvalidKey,
      );
    });

    test('rejects a secret half that belongs to another key', () {
      final other = MlKem1024.keyPairFromSeed(pattern(64, 9));
      final key = Uint8List.fromList(kem.decapsulationKey)
        ..setRange(0, 1536, other.decapsulationKey);
      expect(
        () => MlKem1024.keyPairFromDecapsulationKey(key),
        throwsA(
          isA<InvalidKeyException>().having(
            (error) => error.message,
            'message',
            contains('do not belong together'),
          ),
        ),
      );
    });
  });

  group('MlDsa87.keyPairFromPrivateKey', () {
    test('rejects a key of the wrong length', () {
      expect(
        () => MlDsa87.keyPairFromPrivateKey(dsa.privateKey.sublist(1)),
        _throwsInvalidKey,
      );
    });

    test('rejects a secret vector out of range', () {
      // The secret vectors start after rho, K and tr. Three set bits are a
      // coefficient of 7, above the largest valid value of 4.
      final key = Uint8List.fromList(dsa.privateKey);
      key[128] |= 0x07;
      expect(() => MlDsa87.keyPairFromPrivateKey(key), _throwsInvalidKey);
    });

    test('rejects a change in any field', () {
      // One byte each in rho, tr, s1, s2 and t0.
      for (final offset in [0, 64, 130, 128 + 7 * 96 + 5, 4896 - 1]) {
        final key = Uint8List.fromList(dsa.privateKey);
        key[offset] ^= 1;
        expect(
          () => MlDsa87.keyPairFromPrivateKey(key),
          _throwsInvalidKey,
          reason: 'offset $offset',
        );
      }
    });

    test('accepts a change in the signing seed, which nothing depends on', () {
      final key = Uint8List.fromList(dsa.privateKey);
      key[32] ^= 1;
      expect(MlDsa87.keyPairFromPrivateKey(key).publicKey, dsa.publicKey);
    });
  });

  group('MlKem1024KeyCodec', () {
    test('writes the structure of RFC 9935', () {
      final publicDer = MlKem1024KeyCodec.publicKeyToDer(kem.encapsulationKey);
      expect(publicDer, _spki(_kemOid, kem.encapsulationKey));
      expect(
        hexEncode(publicDer.sublist(0, 22)),
        '30820632300b0609608648016503040403038206210 0'.replaceAll(' ', ''),
      );

      final privateDer = MlKem1024KeyCodec.privateKeyToDer(kem);
      expect(
        hexEncode(privateDer),
        '3054020100300b06096086480165030404030442'
        '8040${hexEncode(pattern(64, 1))}',
      );
    });

    test('round trips through DER and PEM', () {
      expect(
        MlKem1024KeyCodec.publicKeyFromDer(
          MlKem1024KeyCodec.publicKeyToDer(kem.encapsulationKey),
        ),
        kem.encapsulationKey,
      );
      final publicPem = MlKem1024KeyCodec.publicKeyToPem(kem.encapsulationKey);
      expect(publicPem, startsWith('-----BEGIN PUBLIC KEY-----\n'));
      expect(
        MlKem1024KeyCodec.publicKeyFromPem(publicPem),
        kem.encapsulationKey,
      );

      final privatePem = MlKem1024KeyCodec.privateKeyToPem(kem);
      expect(privatePem, startsWith('-----BEGIN PRIVATE KEY-----\n'));
      final restored = MlKem1024KeyCodec.privateKeyFromPem(privatePem);
      expect(restored.seed, kem.seed);
      expect(restored.decapsulationKey, kem.decapsulationKey);
      expect(restored.encapsulationKey, kem.encapsulationKey);
    });

    test('reads the expanded format and writes it back', () {
      final der = _pkcs8(
        _kemOid,
        derEncode(derOctetString, [kem.decapsulationKey]),
      );
      final restored = MlKem1024KeyCodec.privateKeyFromDer(der);
      expect(restored.seed, isNull);
      expect(restored.decapsulationKey, kem.decapsulationKey);
      expect(restored.encapsulationKey, kem.encapsulationKey);
      expect(MlKem1024KeyCodec.privateKeyToDer(restored), der);
    });

    test('reads the format with both and checks that they agree', () {
      Uint8List both(Uint8List seed, Uint8List expandedKey) => _pkcs8(
        _kemOid,
        derEncode(derSequence, [
          derEncode(derOctetString, [seed]),
          derEncode(derOctetString, [expandedKey]),
        ]),
      );

      final restored = MlKem1024KeyCodec.privateKeyFromDer(
        both(kem.seed!, kem.decapsulationKey),
      );
      expect(restored.seed, kem.seed);
      expect(restored.decapsulationKey, kem.decapsulationKey);

      final other = MlKem1024.keyPairFromSeed(pattern(64, 9));
      expect(
        () => MlKem1024KeyCodec.privateKeyFromDer(
          both(kem.seed!, other.decapsulationKey),
        ),
        throwsA(
          isA<InvalidKeyException>().having(
            (error) => error.message,
            'message',
            contains('do not describe the same key'),
          ),
        ),
      );
    });

    test('rejects an invalid public key in both directions', () {
      // All ones is a coefficient of 4095, which is not below q.
      final notReduced = Uint8List.fromList(kem.encapsulationKey)
        ..fillRange(0, 3, 0xff);
      expect(
        () => MlKem1024KeyCodec.publicKeyToDer(notReduced),
        _throwsInvalidKey,
      );
      expect(
        () => MlKem1024KeyCodec.publicKeyFromDer(_spki(_kemOid, notReduced)),
        _throwsInvalidKey,
      );
      expect(
        () => MlKem1024KeyCodec.publicKeyFromDer(
          _spki(_kemOid, kem.encapsulationKey.sublist(1)),
        ),
        _throwsInvalidKey,
      );
    });

    test('rejects a key of another algorithm', () {
      expect(
        () => MlKem1024KeyCodec.publicKeyFromDer(
          MlDsa87KeyCodec.publicKeyToDer(dsa.publicKey),
        ),
        throwsA(
          isA<InvalidKeyException>().having(
            (error) => error.message,
            'message',
            contains('not an ML-KEM-1024 key'),
          ),
        ),
      );
      expect(
        () => MlKem1024KeyCodec.privateKeyFromDer(
          MlDsa87KeyCodec.privateKeyToDer(dsa),
        ),
        _throwsInvalidKey,
      );
      expect(
        () => MlKem1024KeyCodec.privateKeyFromPem(
          MlKem1024KeyCodec.publicKeyToPem(kem.encapsulationKey),
        ),
        _throwsInvalidKey,
      );
    });
  });

  group('MlDsa87KeyCodec', () {
    test('writes the structure of RFC 9881', () {
      expect(
        MlDsa87KeyCodec.publicKeyToDer(dsa.publicKey),
        _spki(_dsaOid, dsa.publicKey),
      );
      expect(
        hexEncode(MlDsa87KeyCodec.privateKeyToDer(dsa)),
        '3034020100300b06096086480165030403130422'
        '8020${hexEncode(pattern(32, 2))}',
      );
    });

    test('round trips through DER and PEM', () {
      final publicPem = MlDsa87KeyCodec.publicKeyToPem(dsa.publicKey);
      expect(MlDsa87KeyCodec.publicKeyFromPem(publicPem), dsa.publicKey);

      final restored = MlDsa87KeyCodec.privateKeyFromPem(
        MlDsa87KeyCodec.privateKeyToPem(dsa),
      );
      expect(restored.seed, dsa.seed);
      expect(restored.privateKey, dsa.privateKey);
      expect(restored.publicKey, dsa.publicKey);
    });

    test('reads the expanded format and writes it back', () {
      final der = _pkcs8(_dsaOid, derEncode(derOctetString, [dsa.privateKey]));
      final restored = MlDsa87KeyCodec.privateKeyFromDer(der);
      expect(restored.seed, isNull);
      expect(restored.privateKey, dsa.privateKey);
      expect(restored.publicKey, dsa.publicKey);
      expect(MlDsa87KeyCodec.privateKeyToDer(restored), der);
    });

    test('reads the format with both and checks that they agree', () {
      Uint8List both(Uint8List seed, Uint8List expandedKey) => _pkcs8(
        _dsaOid,
        derEncode(derSequence, [
          derEncode(derOctetString, [seed]),
          derEncode(derOctetString, [expandedKey]),
        ]),
      );

      expect(
        MlDsa87KeyCodec.privateKeyFromDer(
          both(dsa.seed!, dsa.privateKey),
        ).publicKey,
        dsa.publicKey,
      );
      final other = MlDsa87.keyPairFromSeed(pattern(32, 9));
      expect(
        () => MlDsa87KeyCodec.privateKeyFromDer(
          both(dsa.seed!, other.privateKey),
        ),
        _throwsInvalidKey,
      );
    });

    test('rejects a public key of the wrong length in both directions', () {
      expect(
        () => MlDsa87KeyCodec.publicKeyToDer(dsa.publicKey.sublist(1)),
        _throwsInvalidKey,
      );
      expect(
        () => MlDsa87KeyCodec.publicKeyFromDer(
          _spki(_dsaOid, [...dsa.publicKey, 0]),
        ),
        _throwsInvalidKey,
      );
    });
  });

  group('malformed encodings', () {
    final seedChoice = derEncode(derContextZero, [dsa.seed!]);
    final goodPrivate = _pkcs8(_dsaOid, seedChoice);
    final goodPublic = _spki(_dsaOid, dsa.publicKey);

    test('the well-formed baselines are accepted', () {
      expect(MlDsa87KeyCodec.privateKeyFromDer(goodPrivate).seed, dsa.seed);
      expect(MlDsa87KeyCodec.publicKeyFromDer(goodPublic), dsa.publicKey);
    });

    final badPrivateKeys = <String, Uint8List>{
      'empty input': Uint8List(0),
      'trailing byte': Uint8List.fromList([...goodPrivate, 0]),
      'truncated': goodPrivate.sublist(0, goodPrivate.length - 1),
      'version 1': _pkcs8(_dsaOid, seedChoice, version: 1),
      'seed too short': _pkcs8(
        _dsaOid,
        derEncode(derContextZero, [dsa.seed!.sublist(1)]),
      ),
      'seed too long': _pkcs8(
        _dsaOid,
        derEncode(derContextZero, [
          [...dsa.seed!, 0],
        ]),
      ),
      'expanded key too short': _pkcs8(
        _dsaOid,
        derEncode(derOctetString, [dsa.privateKey.sublist(1)]),
      ),
      'data after the seed': _pkcs8(_dsaOid, [...seedChoice, 0x05, 0x00]),
      'unknown choice': _pkcs8(_dsaOid, derEncode(0x81, [dsa.seed!])),
      'empty choice': _pkcs8(_dsaOid, const []),
      'both with a third element': _pkcs8(
        _dsaOid,
        derEncode(derSequence, [
          derEncode(derOctetString, [dsa.seed!]),
          derEncode(derOctetString, [dsa.privateKey]),
          derEncode(derOctetString, [const []]),
        ]),
      ),
      'both with the seed tagged as in the seed format': _pkcs8(
        _dsaOid,
        derEncode(derSequence, [
          seedChoice,
          derEncode(derOctetString, [dsa.privateKey]),
        ]),
      ),
      'parameters present': derEncode(derSequence, [
        derEncode(derInteger, [
          [0],
        ]),
        _algorithm(_dsaOid, [0x05, 0x00]),
        derEncode(derOctetString, [seedChoice]),
      ]),
      'attributes after the key': derEncode(derSequence, [
        derEncode(derInteger, [
          [0],
        ]),
        _algorithm(_dsaOid),
        derEncode(derOctetString, [seedChoice]),
        derEncode(0xa0, [const []]),
      ]),
      'not a sequence': derEncode(derOctetString, [goodPrivate]),
      // The same content with its length written in two bytes.
      'length not in shortest form': Uint8List.fromList([
        0x30,
        0x81,
        goodPrivate[1],
        ...goodPrivate.sublist(2),
      ]),
      'indefinite length': Uint8List.fromList([
        0x30,
        0x80,
        ...goodPrivate.sublist(2),
        0,
        0,
      ]),
      'length of four bytes': Uint8List.fromList([
        0x30,
        0x84,
        0,
        0,
        0,
        goodPrivate[1],
        ...goodPrivate.sublist(2),
      ]),
      'length cut short': Uint8List.fromList([0x30, 0x82, 0x01]),
      'only a tag': Uint8List.fromList([0x30]),
      'length beyond the data': Uint8List.fromList([0x30, 0x7f, 0x02]),
    };

    for (final MapEntry(key: name, value: der) in badPrivateKeys.entries) {
      test('private key: $name', () {
        expect(
          () => MlDsa87KeyCodec.privateKeyFromDer(der),
          throwsA(
            isA<InvalidKeyException>().having(
              (error) => error.message,
              'message',
              startsWith('Malformed ML-DSA-87 private key: '),
            ),
          ),
        );
      });
    }

    final badPublicKeys = <String, Uint8List>{
      'empty input': Uint8List(0),
      'trailing byte': Uint8List.fromList([...goodPublic, 0]),
      'unused bits': _spki(_dsaOid, dsa.publicKey, unusedBits: 1),
      'empty bit string': derEncode(derSequence, [
        _algorithm(_dsaOid),
        derEncode(derBitString, [const []]),
      ]),
      'parameters present': derEncode(derSequence, [
        _algorithm(_dsaOid, [0x05, 0x00]),
        derEncode(derBitString, [
          [0],
          dsa.publicKey,
        ]),
      ]),
      'octet string instead of bit string': derEncode(derSequence, [
        _algorithm(_dsaOid),
        derEncode(derOctetString, [dsa.publicKey]),
      ]),
      'data after the key': derEncode(derSequence, [
        _algorithm(_dsaOid),
        derEncode(derBitString, [
          [0],
          dsa.publicKey,
        ]),
        [0x05, 0x00],
      ]),
    };

    for (final MapEntry(key: name, value: der) in badPublicKeys.entries) {
      test('public key: $name', () {
        expect(
          () => MlDsa87KeyCodec.publicKeyFromDer(der),
          throwsA(
            isA<InvalidKeyException>().having(
              (error) => error.message,
              'message',
              startsWith('Malformed ML-DSA-87 public key: '),
            ),
          ),
        );
      });
    }

    test('PEM text that is not Base64 or has another label', () {
      for (final pem in [
        '-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n',
        '-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n'
            '-----END ENCRYPTED PRIVATE KEY-----\n',
        'not a key',
      ]) {
        expect(
          () => MlDsa87KeyCodec.privateKeyFromPem(pem),
          throwsA(
            isA<InvalidKeyException>().having(
              (error) => error.message,
              'message',
              startsWith('Malformed ML-DSA-87 PEM text: '),
            ),
          ),
          reason: pem,
        );
      }
    });

    test('error messages never contain key bytes', () {
      final seedHex = hexEncode(dsa.seed!);
      for (final der in badPrivateKeys.values) {
        try {
          MlDsa87KeyCodec.privateKeyFromDer(der);
          fail('should have thrown');
        } on InvalidKeyException catch (error) {
          expect(error.message, isNot(contains(seedHex.substring(0, 8))));
        }
      }
    });

    test('the encoder refuses content that is too long for it', () {
      expect(
        () => derEncode(derOctetString, [Uint8List(0x10000)]),
        throwsArgumentError,
      );
    });
  });
}
