import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

void main() {
  final keyPair = MlKem1024.keyPairFromSeed(pattern(64, 21));

  group('MlKem1024 sizes', () {
    test('match FIPS 203 table 3', () {
      expect(MlKem1024.encapsulationKeyLength, 1568);
      expect(MlKem1024.decapsulationKeyLength, 3168);
      expect(MlKem1024.ciphertextLength, 1568);
      expect(MlKem1024.sharedSecretLength, 32);
    });

    test('are respected by the outputs', () {
      final sent = MlKem1024.encapsulate(keyPair.encapsulationKey);
      expect(keyPair.encapsulationKey, hasLength(1568));
      expect(keyPair.decapsulationKey, hasLength(3168));
      expect(sent.ciphertext, hasLength(1568));
      expect(sent.sharedSecret, hasLength(32));
    });
  });

  group('MlKem1024 key exchange', () {
    test('both sides derive the same secret', () {
      for (var i = 0; i < 5; i++) {
        final receiver = MlKem1024.generateKeyPair();
        final sent = MlKem1024.encapsulate(receiver.encapsulationKey);
        final received = MlKem1024.decapsulate(
          receiver.decapsulationKey,
          sent.ciphertext,
        );
        expect(received, sent.sharedSecret);
      }
    });

    test('every encapsulation is fresh', () {
      final first = MlKem1024.encapsulate(keyPair.encapsulationKey);
      final second = MlKem1024.encapsulate(keyPair.encapsulationKey);
      expect(first.ciphertext, isNot(second.ciphertext));
      expect(first.sharedSecret, isNot(second.sharedSecret));
    });

    test('generated key pairs are distinct', () {
      expect(
        MlKem1024.generateKeyPair().encapsulationKey,
        isNot(MlKem1024.generateKeyPair().encapsulationKey),
      );
    });

    test('the shared secret works as an AES-256-GCM key', () {
      final sent = MlKem1024.encapsulate(keyPair.encapsulationKey);
      final nonce = Aes256Gcm.generateNonce();
      final sealed = Aes256Gcm(
        sent.sharedSecret,
      ).seal(nonce: nonce, plaintext: pattern(50, 1));

      final received = MlKem1024.decapsulate(
        keyPair.decapsulationKey,
        sent.ciphertext,
      );
      expect(
        Aes256Gcm(received).open(nonce: nonce, ciphertext: sealed),
        pattern(50, 1),
      );
    });
  });

  group('MlKem1024 seeds', () {
    test('the same seed gives the same key pair', () {
      final again = MlKem1024.keyPairFromSeed(pattern(64, 21));
      expect(again.encapsulationKey, keyPair.encapsulationKey);
      expect(again.decapsulationKey, keyPair.decapsulationKey);
    });

    test('each half of the seed matters', () {
      final seed = pattern(64, 21);
      final changedD = Uint8List.fromList(seed)..[0] ^= 1;
      final changedZ = Uint8List.fromList(seed)..[63] ^= 1;
      expect(
        MlKem1024.keyPairFromSeed(changedD).encapsulationKey,
        isNot(keyPair.encapsulationKey),
      );
      // z only feeds implicit rejection, so the public key is unchanged.
      final withOtherZ = MlKem1024.keyPairFromSeed(changedZ);
      expect(withOtherZ.encapsulationKey, keyPair.encapsulationKey);
      expect(withOtherZ.decapsulationKey, isNot(keyPair.decapsulationKey));
    });

    test('a seed of the wrong length is rejected', () {
      for (final length in [0, 32, 63, 65]) {
        expect(
          () => MlKem1024.keyPairFromSeed(Uint8List(length)),
          throwsArgumentError,
          reason: 'seed length $length',
        );
      }
    });
  });

  group('MlKem1024 implicit rejection', () {
    final sent = MlKem1024.encapsulate(keyPair.encapsulationKey);

    test('a modified ciphertext yields a different secret, not an error', () {
      for (final position in [0, 700, 1407, 1408, 1567]) {
        final tampered = Uint8List.fromList(sent.ciphertext)..[position] ^= 1;
        final secret = MlKem1024.decapsulate(
          keyPair.decapsulationKey,
          tampered,
        );
        expect(secret, hasLength(32));
        expect(secret, isNot(sent.sharedSecret), reason: 'byte $position');
      }
    });

    test('the rejection secret is stable for a given ciphertext', () {
      final tampered = Uint8List.fromList(sent.ciphertext)..[5] ^= 0x80;
      expect(
        MlKem1024.decapsulate(keyPair.decapsulationKey, tampered),
        MlKem1024.decapsulate(keyPair.decapsulationKey, tampered),
      );
    });
  });

  group('MlKem1024 input validation', () {
    final sent = MlKem1024.encapsulate(keyPair.encapsulationKey);
    final rejectsKey = throwsA(isA<InvalidKeyException>());

    test('encapsulate rejects keys of the wrong length', () {
      for (final length in [0, 800, 1184, 1567, 1569]) {
        expect(
          () => MlKem1024.encapsulate(Uint8List(length)),
          rejectsKey,
          reason: 'key length $length',
        );
      }
    });

    test('encapsulate rejects a coefficient that is not reduced', () {
      // Force the first 12-bit coefficient to 4095, which is above q.
      final invalid = Uint8List.fromList(keyPair.encapsulationKey)
        ..[0] = 0xff
        ..[1] |= 0x0f;
      expect(() => MlKem1024.encapsulate(invalid), rejectsKey);
    });

    test('decapsulate rejects keys of the wrong length', () {
      for (final length in [0, 1632, 2400, 3167, 3169]) {
        expect(
          () => MlKem1024.decapsulate(Uint8List(length), sent.ciphertext),
          rejectsKey,
          reason: 'key length $length',
        );
      }
    });

    test('decapsulate rejects a corrupted key', () {
      // Byte 2000 lies inside the embedded encapsulation key, so the stored
      // hash no longer matches.
      final corrupted = Uint8List.fromList(keyPair.decapsulationKey)
        ..[2000] ^= 1;
      expect(
        () => MlKem1024.decapsulate(corrupted, sent.ciphertext),
        rejectsKey,
      );
    });

    test('decapsulate rejects ciphertexts of the wrong length', () {
      for (final length in [0, 768, 1088, 1567, 1569]) {
        expect(
          () => MlKem1024.decapsulate(
            keyPair.decapsulationKey,
            Uint8List(length),
          ),
          throwsA(isA<InvalidCiphertextException>()),
          reason: 'ciphertext length $length',
        );
      }
    });

    test('exceptions describe the problem without leaking data', () {
      try {
        MlKem1024.decapsulate(keyPair.decapsulationKey, Uint8List(3));
        fail('expected an exception');
      } on InvalidCiphertextException catch (error) {
        expect(error.message, contains('1568'));
        expect(error.toString(), startsWith('InvalidCiphertextException: '));
      }
    });
  });
}
