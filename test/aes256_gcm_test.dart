import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/internal/aes256.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/reference_vectors.dart';

void main() {
  group('Aes256 block cipher', () {
    test('matches the FIPS 197 appendix C.3 example', () {
      final key = Uint8List.fromList(List<int>.generate(32, (i) => i));
      final block = hexDecode('00112233445566778899aabbccddeeff');
      Aes256(key).encryptBlock(block, block);
      expect(hexEncode(block), '8ea2b7ca516745bfeafc49904b496089');
    });

    test('the S-box circuit matches the definition for all 256 inputs', () {
      final expected = _sboxFromDefinition();
      final planes = Uint32List(8);
      final bytes = Uint8List(32);
      for (var start = 0; start < 256; start += 32) {
        for (var j = 0; j < 32; j++) {
          bytes[j] = start + j;
        }
        aesPack(bytes, 0, 32, planes);
        aesSubBytes(planes);
        aesUnpack(planes, bytes, 0, 32);
        expect(bytes, expected.sublist(start, start + 32));
      }
    });

    test('packing into bit planes round-trips', () {
      final bytes = Uint8List.fromList(
        List<int>.generate(32, (i) => 7 * i + 3),
      );
      final planes = Uint32List(8);
      final restored = Uint8List(32);
      aesPack(bytes, 0, 32, planes);
      aesUnpack(planes, restored, 0, 32);
      expect(restored, bytes);
    });

    test('two blocks encrypted together match two single encryptions', () {
      final cipher = Aes256(
        Uint8List.fromList(List<int>.generate(32, (i) => 255 - i)),
      );
      final pair = Uint8List.fromList(List<int>.generate(32, (i) => 11 * i));
      final expected = Uint8List(32);
      final block = Uint8List(16);
      for (var offset = 0; offset < 32; offset += 16) {
        cipher.encryptBlock(
          Uint8List.sublistView(pair, offset, offset + 16),
          block,
        );
        expected.setRange(offset, offset + 16, block);
      }
      cipher.encryptTwoBlocks(pair, pair);
      expect(pair, expected);
    });
  });

  group('Aes256Gcm known answers', () {
    // Test cases 13 to 16 of "The Galois/Counter Mode of Operation (GCM)" by
    // McGrew and Viega, the AES-256 cases with a 96-bit nonce.
    final zeroKey = Uint8List(32);
    final zeroNonce = Uint8List(12);
    final key = hexDecode(
      'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308',
    );
    final nonce = hexDecode('cafebabefacedbaddecaf888');
    final plaintext = hexDecode(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
      '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255',
    );

    test('test case 13: empty plaintext', () {
      final sealed = Aes256Gcm(
        zeroKey,
      ).seal(nonce: zeroNonce, plaintext: Uint8List(0));
      expect(hexEncode(sealed), '530f8afbc74536b9a963b4f1c4cb738b');
    });

    test('test case 14: one zero block', () {
      final sealed = Aes256Gcm(
        zeroKey,
      ).seal(nonce: zeroNonce, plaintext: Uint8List(16));
      expect(
        hexEncode(sealed),
        'cea7403d4d606b6e074ec5d3baf39d18'
        'd0d1c8a799996bf0265b98b5d48ab919',
      );
    });

    test('test case 15: four blocks', () {
      final sealed = Aes256Gcm(key).seal(nonce: nonce, plaintext: plaintext);
      expect(
        hexEncode(sealed),
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad'
        'b094dac5d93471bdec1a502270e3cc6c',
      );
    });

    test('test case 16: partial block with associated data', () {
      final sealed = Aes256Gcm(key).seal(
        nonce: nonce,
        plaintext: Uint8List.sublistView(plaintext, 0, 60),
        associatedData: hexDecode('feedfacedeadbeeffeedfacedeadbeefabaddad2'),
      );
      expect(
        hexEncode(sealed),
        '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
        '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
        '76fc6ece0f4e1768cddf8853bb2d551b',
      );
    });

    test('matches an independent implementation for many lengths', () {
      final cipher = Aes256Gcm(pattern(32, 1));
      for (final (plaintextLength, aadLength, expected) in aes256GcmVectors) {
        final sealed = cipher.seal(
          nonce: pattern(12, 2),
          plaintext: pattern(plaintextLength, 3),
          associatedData: pattern(aadLength, 4),
        );
        expect(
          hexEncode(sealed),
          expected,
          reason: 'plaintext $plaintextLength, associated data $aadLength',
        );
        final opened = cipher.open(
          nonce: pattern(12, 2),
          ciphertext: sealed,
          associatedData: pattern(aadLength, 4),
        );
        expect(opened, pattern(plaintextLength, 3));
      }
    });
  });

  group('Aes256Gcm behaviour', () {
    final key = pattern(32, 9);
    final nonce = pattern(12, 8);
    final message = pattern(100, 5);
    final header = pattern(20, 6);

    test('round trips with random key and nonce', () {
      final cipher = Aes256Gcm(Aes256Gcm.generateKey());
      final freshNonce = Aes256Gcm.generateNonce();
      final sealed = cipher.seal(nonce: freshNonce, plaintext: message);
      expect(sealed, hasLength(message.length + Aes256Gcm.tagLength));
      expect(cipher.open(nonce: freshNonce, ciphertext: sealed), message);
    });

    test('treats missing and empty associated data alike', () {
      final cipher = Aes256Gcm(key);
      expect(
        cipher.seal(nonce: nonce, plaintext: message),
        cipher.seal(
          nonce: nonce,
          plaintext: message,
          associatedData: Uint8List(0),
        ),
      );
    });

    test('rejects every single-bit change to the sealed message', () {
      final cipher = Aes256Gcm(key);
      final sealed = cipher.seal(
        nonce: nonce,
        plaintext: message,
        associatedData: header,
      );
      for (var i = 0; i < sealed.length; i++) {
        final tampered = Uint8List.fromList(sealed)..[i] ^= 0x01;
        expect(
          () => cipher.open(
            nonce: nonce,
            ciphertext: tampered,
            associatedData: header,
          ),
          throwsA(isA<AuthenticationException>()),
          reason: 'flipped byte $i',
        );
      }
    });

    test('rejects a different nonce, key or associated data', () {
      final cipher = Aes256Gcm(key);
      final sealed = cipher.seal(
        nonce: nonce,
        plaintext: message,
        associatedData: header,
      );
      final failsAuthentication = throwsA(isA<AuthenticationException>());
      expect(
        () => cipher.open(
          nonce: pattern(12, 99),
          ciphertext: sealed,
          associatedData: header,
        ),
        failsAuthentication,
      );
      expect(
        () => Aes256Gcm(
          pattern(32, 99),
        ).open(nonce: nonce, ciphertext: sealed, associatedData: header),
        failsAuthentication,
      );
      expect(
        () => cipher.open(nonce: nonce, ciphertext: sealed),
        failsAuthentication,
      );
    });

    test('sealMessage puts a fresh nonce in front of the sealed data', () {
      final cipher = Aes256Gcm(key);
      final sealed = cipher.sealMessage(
        plaintext: message,
        associatedData: header,
      );
      expect(Aes256Gcm.messageOverhead, 28);
      expect(sealed, hasLength(message.length + 28));
      expect(
        sealed.sublist(12),
        cipher.seal(
          nonce: sealed.sublist(0, 12),
          plaintext: message,
          associatedData: header,
        ),
      );
      expect(
        cipher.openMessage(message: sealed, associatedData: header),
        message,
      );

      final again = cipher.sealMessage(
        plaintext: message,
        associatedData: header,
      );
      expect(again.sublist(0, 12), isNot(sealed.sublist(0, 12)));
      expect(again, isNot(sealed));
    });

    test('sealMessage and openMessage handle an empty plaintext', () {
      final cipher = Aes256Gcm(key);
      final sealed = cipher.sealMessage(plaintext: Uint8List(0));
      expect(sealed, hasLength(28));
      expect(cipher.openMessage(message: sealed), isEmpty);
    });

    test('openMessage rejects every single-bit change', () {
      final cipher = Aes256Gcm(key);
      final sealed = cipher.sealMessage(
        plaintext: pattern(20, 7),
        associatedData: header,
      );
      for (var bit = 0; bit < sealed.length * 8; bit++) {
        final tampered = Uint8List.fromList(sealed);
        tampered[bit >> 3] ^= 1 << (bit & 7);
        expect(
          () => cipher.openMessage(message: tampered, associatedData: header),
          throwsA(isA<AuthenticationException>()),
          reason: 'bit $bit',
        );
      }
      expect(
        () => cipher.openMessage(message: sealed),
        throwsA(isA<AuthenticationException>()),
      );
      expect(
        () => Aes256Gcm(
          pattern(32, 10),
        ).openMessage(message: sealed, associatedData: header),
        throwsA(isA<AuthenticationException>()),
      );
    });

    test('openMessage rejects input shorter than a nonce and a tag', () {
      for (final length in [0, 12, 16, 27]) {
        expect(
          () => Aes256Gcm(key).openMessage(message: Uint8List(length)),
          throwsA(isA<AuthenticationException>()),
          reason: 'length $length',
        );
      }
    });

    test('exceptions print their class name and message', () {
      expect(
        const AuthenticationException('a').toString(),
        'AuthenticationException: a',
      );
      expect(
        const InvalidKeyException('b').toString(),
        'InvalidKeyException: b',
      );
      expect(
        const InvalidCiphertextException('c').toString(),
        'InvalidCiphertextException: c',
      );
    });

    test('rejects input shorter than a tag', () {
      expect(
        () => Aes256Gcm(key).open(nonce: nonce, ciphertext: Uint8List(15)),
        throwsA(isA<AuthenticationException>()),
      );
    });

    test('rejects keys that are not 256 bits', () {
      for (final length in [0, 16, 24, 31, 33]) {
        expect(
          () => Aes256Gcm(Uint8List(length)),
          throwsA(isA<InvalidKeyException>()),
          reason: 'key length $length',
        );
      }
    });

    test('rejects nonces that are not 96 bits', () {
      final cipher = Aes256Gcm(key);
      for (final length in [0, 8, 11, 13, 16]) {
        expect(
          () => cipher.seal(nonce: Uint8List(length), plaintext: message),
          throwsArgumentError,
          reason: 'nonce length $length',
        );
        expect(
          () => cipher.open(nonce: Uint8List(length), ciphertext: message),
          throwsArgumentError,
          reason: 'nonce length $length',
        );
      }
    });

    test('generates keys and nonces of the right size', () {
      expect(Aes256Gcm.generateKey(), hasLength(32));
      expect(Aes256Gcm.generateNonce(), hasLength(12));
      expect(Aes256Gcm.generateKey(), isNot(Aes256Gcm.generateKey()));
    });
  });
}

/// The AES S-box from its definition (FIPS 197, section 5.1.1): the inverse
/// in GF(2^8) followed by an affine transformation.
Uint8List _sboxFromDefinition() {
  int rotateLeft8(int value, int shift) =>
      ((value << shift) | (value >> (8 - shift))) & 0xff;

  final sbox = Uint8List(256);
  // p walks the field by repeated multiplication by 3 while q walks it by
  // repeated division by 3, so q is always the inverse of p.
  var p = 1;
  var q = 1;
  do {
    p = (p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1b : 0)) & 0xff;
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 0xff;
    if ((q & 0x80) != 0) q ^= 0x09;
    sbox[p] =
        q ^
        rotateLeft8(q, 1) ^
        rotateLeft8(q, 2) ^
        rotateLeft8(q, 3) ^
        rotateLeft8(q, 4) ^
        0x63;
  } while (p != 1);
  sbox[0] = 0x63;
  return sbox;
}
