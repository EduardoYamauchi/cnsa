import 'dart:math';

import 'package:cnsa/src/mldsa/field.dart';
import 'package:cnsa/src/mldsa/params.dart';
import 'package:cnsa/src/mldsa/rounding.dart';
import 'package:cnsa/src/mlkem/codec.dart';
import 'package:cnsa/src/mlkem/field.dart';
import 'package:cnsa/src/mlkem/ntt.dart';
import 'package:cnsa/src/mlkem/params.dart';
import 'package:test/test.dart';

/// The division-free arithmetic is compared here with the plain `%` and `~/`
/// operators, which are the definition. The loops count mismatches instead
/// of calling `expect` millions of times.
void main() {
  group('ML-KEM arithmetic without division', () {
    test('kemQuotient and kemReduce match ~/ and % on their whole domain', () {
      var mismatches = 0;
      for (var x = 0; x < 1 << 25; x++) {
        if (kemQuotient(x) != x ~/ kemQ) mismatches++;
        if (kemReduce(x) != x % kemQ) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('the domain of kemReduce covers a sum of two products', () {
      expect(2 * (kemQ - 1) * (kemQ - 1), lessThan(1 << 25));
    });

    test('kemNormalize matches % on [0, 2q)', () {
      var mismatches = 0;
      for (var x = 0; x < 2 * kemQ; x++) {
        if (kemNormalize(x) != x % kemQ) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('kemCompress matches its definition for every coefficient', () {
      for (final bits in [1, kemDv, kemDu]) {
        final compressed = KemPolynomial(kemN);
        var mismatches = 0;
        for (var start = 0; start < kemQ; start += kemN) {
          for (var i = 0; i < kemN; i++) {
            compressed[i] = (start + i) % kemQ;
          }
          kemCompress(compressed, bits);
          for (var i = 0; i < kemN; i++) {
            final x = (start + i) % kemQ;
            final expected =
                (((x << bits) + (kemQ >> 1)) ~/ kemQ) % (1 << bits);
            if (compressed[i] != expected) mismatches++;
          }
        }
        expect(mismatches, 0, reason: 'bits = $bits');
      }
    });
  });

  group('ML-DSA arithmetic without division', () {
    test('dsaReduce is exact around every multiple of q', () {
      // The quotient estimate can only be wrong next to a multiple of q, so
      // those are the inputs that matter.
      var mismatches = 0;
      for (var k = 0; k < dsaQ; k++) {
        final multiple = k * dsaQ;
        if (dsaReduce(multiple) != 0) mismatches++;
        if (dsaReduce(multiple + 1) != 1) mismatches++;
        if (dsaReduce(multiple + dsaQ - 1) != dsaQ - 1) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('dsaReduce matches % on random products and on the largest input', () {
      final random = Random(204);
      var mismatches = 0;
      for (var i = 0; i < 2000000; i++) {
        final a = random.nextInt(dsaQ);
        final b = random.nextInt(dsaQ);
        final c = random.nextInt(dsaQ);
        if (dsaReduce(a * b + c) != (a * b + c) % dsaQ) mismatches++;
      }
      expect(mismatches, 0);

      const largest = (dsaQ - 1) * (dsaQ - 1) + (dsaQ - 1);
      expect(dsaReduce(largest), largest % dsaQ);
      expect(dsaReduce(2 * (dsaQ - 1) * (dsaQ - 1)), 2);
    });

    test('dsaNormalize and dsaFromSigned match % on their whole domain', () {
      var mismatches = 0;
      for (var x = 0; x < 2 * dsaQ; x++) {
        if (dsaNormalize(x) != x % dsaQ) mismatches++;
        if (dsaFromSigned(x - dsaQ) != x % dsaQ) mismatches++;
      }
      expect(mismatches, 0);
      expect(dsaFromSigned(-(dsaQ - 1)), 1);
      expect(dsaFromSigned(dsaQ - 1), dsaQ - 1);
    });

    test('dsaCentered and dsaMagnitude match their definition', () {
      var mismatches = 0;
      for (var r = 0; r < dsaQ; r++) {
        final centered = r > (dsaQ - 1) ~/ 2 ? r - dsaQ : r;
        if (dsaCentered(r) != centered) mismatches++;
        if (dsaMagnitude(r) != centered.abs()) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('high and low bits match FIPS 204 algorithm 36 for every residue', () {
      const alpha = 2 * dsaGamma2;
      var mismatches = 0;
      for (var r = 0; r < dsaQ; r++) {
        var low = r % alpha;
        if (low > dsaGamma2) low -= alpha;
        int high;
        if (r - low == dsaQ - 1) {
          high = 0;
          low -= 1;
        } else {
          high = (r - low) ~/ alpha;
        }
        if (dsaHighBits(r) != high) mismatches++;
        if (dsaLowBits(r) != low) mismatches++;
      }
      expect(mismatches, 0);
    });

    test('Power2Round matches FIPS 204 algorithm 35 for every residue', () {
      const modulus = 1 << dsaD;
      var mismatches = 0;
      for (var r = 0; r < dsaQ; r++) {
        var low = r % modulus;
        if (low > modulus ~/ 2) low -= modulus;
        if (dsaPower2RoundLow(r) != low) mismatches++;
        if (dsaPower2RoundHigh(r) != (r - low) ~/ modulus) mismatches++;
      }
      expect(mismatches, 0);
    });
  });
}
