import 'dart:convert';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

void main() {
  // The inputs of test case 2 of RFC 4231. The expected tags were computed
  // with OpenSSL 3.6.5 (`openssl mac -digest SHA384 HMAC` and SHA512).
  final jefe = utf8.encode('Jefe');
  final question = utf8.encode('what do ya want for nothing?');

  group('HmacSha384', () {
    test('RFC 4231, test case 2', () {
      expect(
        hexEncode(HmacSha384.mac(jefe, question)),
        'af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e'
        '8e2240ca5e69e2c78b3239ecfab21649',
      );
    });

    test('verifies its own tag and rejects any other', () {
      final tag = HmacSha384.mac(jefe, question);
      expect(HmacSha384.verify(jefe, question, tag), isTrue);
      for (var i = 0; i < tag.length; i++) {
        final damaged = Uint8List.fromList(tag)..[i] ^= 1;
        expect(HmacSha384.verify(jefe, question, damaged), isFalse);
      }
      expect(HmacSha384.verify(jefe, [...question, 0], tag), isFalse);
      // HMAC pads a short key with zero bytes, so a key with a zero byte
      // appended gives the same tag (RFC 2104). Any other byte changes it.
      expect(HmacSha384.verify([...jefe, 0], question, tag), isTrue);
      expect(HmacSha384.verify([...jefe, 1], question, tag), isFalse);
    });

    test('rejects a truncated or extended tag', () {
      final tag = HmacSha384.mac(jefe, question);
      expect(HmacSha384.verify(jefe, question, tag.sublist(0, 24)), isFalse);
      expect(HmacSha384.verify(jefe, question, [...tag, 0]), isFalse);
      expect(HmacSha384.verify(jefe, question, const []), isFalse);
    });

    test('hashes a key longer than a block, like RFC 2104 says', () {
      final longKey = Uint8List(131)..fillRange(0, 131, 0xaa);
      expect(
        HmacSha384.mac(longKey, question),
        HmacSha384.mac(Sha384.hash(longKey), question),
      );
    });
  });

  group('HmacSha512', () {
    test('RFC 4231, test case 2', () {
      expect(
        hexEncode(HmacSha512.mac(jefe, question)),
        '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554'
        '9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
      );
    });

    test('verifies its own tag and rejects a damaged one', () {
      final tag = HmacSha512.mac(jefe, question);
      expect(HmacSha512.verify(jefe, question, tag), isTrue);
      expect(
        HmacSha512.verify(jefe, question, Uint8List.fromList(tag)..[63] ^= 1),
        isFalse,
      );
      expect(HmacSha512.verify(jefe, question, tag.sublist(0, 32)), isFalse);
    });
  });

  group('HkdfSha384', () {
    final secret = Uint8List.fromList(List.generate(32, (i) => i));
    final info = utf8.encode('cnsa test');

    test('derive is extract followed by expand', () {
      final salt = Uint8List.fromList(List.generate(13, (i) => 0xf0 + i));
      expect(
        HkdfSha384.derive(secret, 42, salt: salt, info: info),
        HkdfSha384.expand(
          HkdfSha384.extract(secret, salt: salt),
          42,
          info: info,
        ),
      );
    });

    test('no salt is the same as 48 zero bytes, as RFC 5869 says', () {
      expect(
        HkdfSha384.extract(secret),
        HkdfSha384.extract(secret, salt: Uint8List(48)),
      );
    });

    test('a longer output starts with the shorter one', () {
      final long = HkdfSha384.derive(secret, 200, info: info);
      expect(HkdfSha384.derive(secret, 31, info: info), long.sublist(0, 31));
      expect(HkdfSha384.derive(secret, 0, info: info), isEmpty);
    });

    test('other info gives other keys', () {
      expect(
        HkdfSha384.derive(secret, 32, info: info),
        isNot(HkdfSha384.derive(secret, 32, info: utf8.encode('other'))),
      );
    });

    test('gives at most 255 blocks', () {
      final prk = HkdfSha384.extract(secret);
      expect(HkdfSha384.expand(prk, HkdfSha384.maxLength), hasLength(12240));
      expect(
        () => HkdfSha384.expand(prk, HkdfSha384.maxLength + 1),
        throwsArgumentError,
      );
      expect(() => HkdfSha384.derive(secret, -1), throwsArgumentError);
    });

    test('rejects a pseudorandom key shorter than 48 bytes', () {
      expect(() => HkdfSha384.expand(Uint8List(47), 32), throwsArgumentError);
      expect(HkdfSha384.expand(Uint8List(48), 32), hasLength(32));
    });
  });

  group('HkdfSha512', () {
    final secret = Uint8List.fromList(List.generate(32, (i) => i));

    test('derive is extract followed by expand', () {
      expect(
        HkdfSha512.derive(secret, 100, info: [1, 2, 3]),
        HkdfSha512.expand(HkdfSha512.extract(secret), 100, info: [1, 2, 3]),
      );
    });

    test('gives at most 255 blocks and needs a 64-byte key', () {
      final prk = HkdfSha512.extract(secret);
      expect(HkdfSha512.expand(prk, HkdfSha512.maxLength), hasLength(16320));
      expect(
        () => HkdfSha512.expand(prk, HkdfSha512.maxLength + 1),
        throwsArgumentError,
      );
      expect(() => HkdfSha512.expand(Uint8List(63), 32), throwsArgumentError);
    });
  });
}
