import 'dart:typed_data';

/// Multiplication by the hash subkey H in GF(2^128), the core of GHASH
/// (NIST SP 800-38D, section 6.3), without table lookups.
///
/// The usual fast implementations index a table with bits of the running
/// hash, which is secret, so their timing depends on the processor cache.
/// This one builds the carry-less product of two 32-bit words from shifts,
/// masks and exclusive-or, with no table and no branch on the data.
/// Karatsuba's method keeps the number of word products down.
///
/// Up to 1.1.3 the word products used integer multiplications on bits
/// spread three positions apart. The timing check found that version
/// slower or faster for some blocks than for others on AMD EPYC
/// processors, and not this one. Two faster versions written for 1.3.0,
/// without word products, were flagged too, one on an AMD EPYC 9V74 and
/// one on an Intel Xeon Platinum 8370C, and were not released. See risk
/// R-17 of `doc/SECURITY_REVIEW.md`.
///
/// No value here exceeds 32 bits after masking, so the code behaves the
/// same on the Dart VM and on the web.
final class GhashKey {
  /// Prepares multiplication by the 16-byte hash subkey [h].
  GhashKey(Uint8List h) {
    final view = ByteData.sublistView(h);
    _h0 = view.getUint32(12);
    _h1 = view.getUint32(8);
    _h2 = view.getUint32(4);
    _h3 = view.getUint32(0);
  }

  // The subkey as an integer, least significant word first.
  late final int _h0;
  late final int _h1;
  late final int _h2;
  late final int _h3;

  final Uint32List _low = Uint32List(4);
  final Uint32List _high = Uint32List(4);
  final Uint32List _middle = Uint32List(4);
  final Uint32List _product = Uint32List(8);

  // The result of the last call to [_multiply32].
  int _wordLow = 0;
  int _wordHigh = 0;

  /// Replaces the 16-byte block [y] with `y * H`.
  void multiply(Uint8List y) {
    final view = ByteData.sublistView(y);
    final a0 = view.getUint32(12);
    final a1 = view.getUint32(8);
    final a2 = view.getUint32(4);
    final a3 = view.getUint32(0);

    // Karatsuba: three 64-bit products instead of four.
    final low = _low;
    final high = _high;
    final middle = _middle;
    _multiply64(a0, a1, _h0, _h1, low);
    _multiply64(a2, a3, _h2, _h3, high);
    _multiply64(a0 ^ a2, a1 ^ a3, _h0 ^ _h2, _h1 ^ _h3, middle);
    for (var i = 0; i < 4; i++) {
      middle[i] ^= low[i] ^ high[i];
    }

    // GCM numbers the bits of a block from the most significant end. Read
    // as ordinary integers the operands are therefore bit-reversed, and so
    // is their 255-bit product, which has to move up by one bit to line up
    // with the 256-bit result.
    final z = _product;
    final c0 = low[0];
    final c1 = low[1];
    final c2 = low[2] ^ middle[0];
    final c3 = low[3] ^ middle[1];
    final c4 = high[0] ^ middle[2];
    final c5 = high[1] ^ middle[3];
    final c6 = high[2];
    final c7 = high[3];
    z[0] = c0 << 1;
    z[1] = (c1 << 1) | (c0 >>> 31);
    z[2] = (c2 << 1) | (c1 >>> 31);
    z[3] = (c3 << 1) | (c2 >>> 31);
    z[4] = (c4 << 1) | (c3 >>> 31);
    z[5] = (c5 << 1) | (c4 >>> 31);
    z[6] = (c6 << 1) | (c5 >>> 31);
    z[7] = (c7 << 1) | (c6 >>> 31);

    // Reduce modulo x^128 + x^7 + x^2 + x + 1. The low four words hold the
    // terms x^128 and above. Each folds into the word four places up, and
    // the bits that fall off the end go to the word three places up.
    for (var i = 0; i < 4; i++) {
      final word = z[i];
      z[i + 4] ^= word ^ (word >>> 1) ^ (word >>> 2) ^ (word >>> 7);
      z[i + 3] ^= (word << 31) ^ (word << 30) ^ (word << 25);
    }

    view
      ..setUint32(0, z[7])
      ..setUint32(4, z[6])
      ..setUint32(8, z[5])
      ..setUint32(12, z[4]);
  }

  /// Writes the 128-bit carry-less product of the 64-bit values `a1:a0` and
  /// `b1:b0` to [out], least significant word first.
  void _multiply64(int a0, int a1, int b0, int b1, Uint32List out) {
    _multiply32(a0, b0);
    final lowLow = _wordLow;
    final lowHigh = _wordHigh;
    _multiply32(a1, b1);
    final highLow = _wordLow;
    final highHigh = _wordHigh;
    _multiply32(a0 ^ a1, b0 ^ b1);
    final middleLow = _wordLow ^ lowLow ^ highLow;
    final middleHigh = _wordHigh ^ lowHigh ^ highHigh;
    out[0] = lowLow;
    out[1] = lowHigh ^ middleLow;
    out[2] = highLow ^ middleHigh;
    out[3] = highHigh;
  }

  /// Computes the 64-bit carry-less product of two 32-bit words and leaves
  /// its halves in [_wordLow] and [_wordHigh].
  ///
  /// Each bit of [b] selects a copy of [a] through a mask of all ones or
  /// zero, and the copy is shifted into place. The loop runs 32 times for
  /// every input.
  void _multiply32(int a, int b) {
    var low = a & -(b & 1) & 0xffffffff;
    var high = 0;
    for (var i = 1; i < 32; i++) {
      final term = a & -((b >>> i) & 1) & 0xffffffff;
      low ^= (term << i) & 0xffffffff;
      high ^= term >>> (32 - i);
    }
    _wordLow = low;
    _wordHigh = high;
  }
}
