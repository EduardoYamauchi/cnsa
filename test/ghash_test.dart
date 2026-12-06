import 'dart:math';
import 'dart:typed_data';

import 'package:cnsa/src/internal/ghash.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

/// Multiplication in GF(2^128) exactly as NIST SP 800-38D, algorithm 1,
/// writes it: one bit at a time. Slow and obviously correct.
Uint8List _referenceMultiply(Uint8List x, Uint8List y) {
  final z = Uint8List(16);
  final v = Uint8List.fromList(y);
  for (var i = 0; i < 128; i++) {
    if ((x[i >> 3] >> (7 - (i & 7))) & 1 == 1) {
      for (var j = 0; j < 16; j++) {
        z[j] ^= v[j];
      }
    }
    final carry = v[15] & 1;
    for (var j = 15; j > 0; j--) {
      v[j] = (v[j] >> 1) | ((v[j - 1] & 1) << 7);
    }
    v[0] >>= 1;
    if (carry == 1) v[0] ^= 0xe1;
  }
  return z;
}

void main() {
  group('GhashKey', () {
    test('matches the bit-by-bit definition on random inputs', () {
      final random = Random(38);
      Uint8List randomBlock() => Uint8List.fromList(
        List<int>.generate(16, (_) => random.nextInt(256)),
      );

      for (var i = 0; i < 2000; i++) {
        final h = randomBlock();
        final y = randomBlock();
        final expected = _referenceMultiply(y, h);
        GhashKey(h).multiply(y);
        expect(hexEncode(y), hexEncode(expected), reason: 'case $i');
      }
    });

    test('gives the same products across many blocks with one key', () {
      final random = Random(1207);
      Uint8List randomBlock() => Uint8List.fromList(
        List<int>.generate(16, (_) => random.nextInt(256)),
      );

      final h = randomBlock();
      final key = GhashKey(h);
      var y = randomBlock();
      for (var i = 0; i < 500; i++) {
        final expected = _referenceMultiply(y, h);
        key.multiply(y);
        expect(hexEncode(y), hexEncode(expected), reason: 'block $i');
        y = Uint8List.fromList(y)..[i % 16] ^= random.nextInt(256);
      }
    });

    test('matches the definition on single bits and extreme blocks', () {
      final blocks = <Uint8List>[
        Uint8List(16),
        Uint8List(16)..fillRange(0, 16, 0xff),
        for (var bit = 0; bit < 128; bit++)
          Uint8List(16)..[bit >> 3] = 0x80 >> (bit & 7),
      ];
      for (final h in blocks) {
        for (final y in blocks) {
          final expected = _referenceMultiply(y, h);
          final actual = Uint8List.fromList(y);
          GhashKey(h).multiply(actual);
          expect(hexEncode(actual), hexEncode(expected));
        }
      }
    });
  });
}
