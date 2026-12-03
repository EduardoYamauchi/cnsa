// SHA-256 is tested here because LMS is built on it.
// cnsa-audit: ignore-file

import 'dart:typed_data';

import 'package:cnsa/src/internal/sha256.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

Uint8List _ascii(String text) => Uint8List.fromList(text.codeUnits);

void main() {
  group('internal SHA-256', () {
    test('matches the examples of FIPS 180-4', () {
      expect(
        hexEncode(Sha256.hash([_ascii('abc')])),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      expect(
        hexEncode(Sha256.hash(const [])),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      );
      expect(
        hexEncode(
          Sha256.hash([
            _ascii('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
          ]),
        ),
        '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
      );
    });

    test('hashes one million times the letter a', () {
      final engine = Sha256();
      final chunk = Uint8List(1000)..fillRange(0, 1000, 0x61);
      for (var i = 0; i < 1000; i++) {
        engine.update(chunk);
      }
      expect(
        hexEncode(engine.digest()),
        'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
      );
    });

    test('gives the same digest however the input is split', () {
      final message = pattern(300, 5);
      final whole = Sha256.hash([message]);
      for (final cut in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 299, 300]) {
        expect(
          Sha256.hash([message.sublist(0, cut), message.sublist(cut)]),
          whole,
          reason: 'cut at $cut',
        );
      }
    });

    test('truncates to the requested length', () {
      final full = Sha256.hash([_ascii('abc')]);
      expect(Sha256.hash([_ascii('abc')], 24), full.sublist(0, 24));
      expect(Sha256.hash([_ascii('abc')], 24), hasLength(24));
    });
  });
}
