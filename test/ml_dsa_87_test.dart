import 'dart:convert';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

void main() {
  final keyPair = MlDsa87.keyPairFromSeed(pattern(32, 31));
  final message = Uint8List.fromList(utf8.encode('firmware v2.4.1'));

  group('MlDsa87 sizes', () {
    test('match FIPS 204 table 2', () {
      expect(MlDsa87.publicKeyLength, 2592);
      expect(MlDsa87.privateKeyLength, 4896);
      expect(MlDsa87.signatureLength, 4627);
    });

    test('are respected by the outputs', () {
      expect(keyPair.publicKey, hasLength(2592));
      expect(keyPair.privateKey, hasLength(4896));
      expect(MlDsa87.sign(keyPair.privateKey, message), hasLength(4627));
    });
  });

  group('MlDsa87 signing', () {
    test('a signature verifies under the matching public key', () {
      final fresh = MlDsa87.generateKeyPair();
      final signature = MlDsa87.sign(fresh.privateKey, message);
      expect(MlDsa87.verify(fresh.publicKey, message, signature), isTrue);
    });

    test('messages of any length can be signed', () {
      for (final length in [0, 1, 64, 5000]) {
        final data = pattern(length, 3);
        final signature = MlDsa87.sign(keyPair.privateKey, data);
        expect(
          MlDsa87.verify(keyPair.publicKey, data, signature),
          isTrue,
          reason: 'message length $length',
        );
      }
    });

    test('hedged signatures differ but all verify', () {
      final first = MlDsa87.sign(keyPair.privateKey, message);
      final second = MlDsa87.sign(keyPair.privateKey, message);
      expect(first, isNot(second));
      expect(MlDsa87.verify(keyPair.publicKey, message, first), isTrue);
      expect(MlDsa87.verify(keyPair.publicKey, message, second), isTrue);
    });

    test('deterministic signatures repeat', () {
      final first = MlDsa87.sign(
        keyPair.privateKey,
        message,
        deterministic: true,
      );
      final second = MlDsa87.sign(
        keyPair.privateKey,
        message,
        deterministic: true,
      );
      expect(first, second);
      expect(MlDsa87.verify(keyPair.publicKey, message, first), isTrue);
    });
  });

  group('MlDsa87 context', () {
    final context = Uint8List.fromList(utf8.encode('example.com/release'));

    test('a signature verifies only under its own context', () {
      final signature = MlDsa87.sign(
        keyPair.privateKey,
        message,
        context: context,
      );
      expect(
        MlDsa87.verify(keyPair.publicKey, message, signature, context: context),
        isTrue,
      );
      expect(MlDsa87.verify(keyPair.publicKey, message, signature), isFalse);
      expect(
        MlDsa87.verify(
          keyPair.publicKey,
          message,
          signature,
          context: Uint8List.fromList(utf8.encode('example.com/other')),
        ),
        isFalse,
      );
    });

    test('no context and an empty context are the same', () {
      final signature = MlDsa87.sign(keyPair.privateKey, message);
      expect(
        MlDsa87.verify(
          keyPair.publicKey,
          message,
          signature,
          context: Uint8List(0),
        ),
        isTrue,
      );
    });

    test('a 255-byte context is accepted and a longer one is rejected', () {
      final longest = pattern(255, 1);
      final signature = MlDsa87.sign(
        keyPair.privateKey,
        message,
        context: longest,
      );
      expect(
        MlDsa87.verify(keyPair.publicKey, message, signature, context: longest),
        isTrue,
      );

      final tooLong = pattern(256, 1);
      expect(
        () => MlDsa87.sign(keyPair.privateKey, message, context: tooLong),
        throwsArgumentError,
      );
      expect(
        () => MlDsa87.verify(
          keyPair.publicKey,
          message,
          signature,
          context: tooLong,
        ),
        throwsArgumentError,
      );
    });
  });

  group('MlDsa87 verification failures', () {
    final signature = MlDsa87.sign(keyPair.privateKey, message);

    test('a different message is rejected', () {
      final other = Uint8List.fromList(message)..[0] ^= 1;
      expect(MlDsa87.verify(keyPair.publicKey, other, signature), isFalse);
    });

    test('a different public key is rejected', () {
      final other = MlDsa87.keyPairFromSeed(pattern(32, 32));
      expect(MlDsa87.verify(other.publicKey, message, signature), isFalse);
    });

    test('a bit flip anywhere in the signature is rejected', () {
      // Positions cover the commitment hash, the response vector and the
      // hint section.
      for (final position in [0, 63, 64, 2000, 4543, 4544, 4600, 4626]) {
        final tampered = Uint8List.fromList(signature)..[position] ^= 1;
        expect(
          MlDsa87.verify(keyPair.publicKey, message, tampered),
          isFalse,
          reason: 'byte $position',
        );
      }
    });

    test('a signature of the wrong length is rejected without throwing', () {
      for (final length in [0, 2420, 3309, 4626, 4628]) {
        expect(
          MlDsa87.verify(keyPair.publicKey, message, Uint8List(length)),
          isFalse,
          reason: 'signature length $length',
        );
      }
    });
  });

  group('MlDsa87 seeds', () {
    test('the same seed gives the same key pair', () {
      final again = MlDsa87.keyPairFromSeed(pattern(32, 31));
      expect(again.publicKey, keyPair.publicKey);
      expect(again.privateKey, keyPair.privateKey);
    });

    test('a seed of the wrong length is rejected', () {
      for (final length in [0, 31, 33, 64]) {
        expect(
          () => MlDsa87.keyPairFromSeed(Uint8List(length)),
          throwsArgumentError,
          reason: 'seed length $length',
        );
      }
    });
  });

  group('MlDsa87 key validation', () {
    final rejectsKey = throwsA(isA<InvalidKeyException>());
    final signature = MlDsa87.sign(keyPair.privateKey, message);

    test('sign rejects private keys of the wrong length', () {
      for (final length in [0, 2560, 4032, 4895, 4897]) {
        expect(
          () => MlDsa87.sign(Uint8List(length), message),
          rejectsKey,
          reason: 'key length $length',
        );
      }
    });

    test('sign rejects a private key with an out-of-range secret', () {
      // Byte 128 starts the packed secret vector s1. Three set bits encode
      // the value 7, which is outside the valid range of 0 to 4.
      final malformed = Uint8List.fromList(keyPair.privateKey)..[128] = 0xff;
      expect(() => MlDsa87.sign(malformed, message), rejectsKey);
    });

    test('verify rejects public keys of the wrong length', () {
      for (final length in [0, 1312, 1952, 2591, 2593]) {
        expect(
          () => MlDsa87.verify(Uint8List(length), message, signature),
          rejectsKey,
          reason: 'key length $length',
        );
      }
    });
  });
}
