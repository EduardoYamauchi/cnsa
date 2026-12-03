import 'dart:typed_data';

/// Multiplication by the hash subkey H in GF(2^128), the core of GHASH
/// (NIST SP 800-38D, section 6.3), without table lookups.
///
/// The usual fast implementations index a table with bits of the running
/// hash, which is secret, so their timing depends on the processor cache.
/// This one computes the carry-less product with ordinary integer
/// multiplications. Each operand is split into three groups of bits that
/// are three positions apart, so the carries of the multiplication fall in
/// the gaps and can be masked away. Karatsuba's method keeps the number of
/// multiplications down.
///
/// No value here exceeds 32 bits, so the code behaves the same on the Dart
/// VM and on the web.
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
  void _multiply32(int a, int b) {
    final aLow = a & 0xffff;
    final aHigh = a >>> 16;
    final bLow = b & 0xffff;
    final bHigh = b >>> 16;
    final low = _multiply16(aLow, bLow);
    final high = _multiply16(aHigh, bHigh);
    final middle = _multiply16(aLow ^ aHigh, bLow ^ bHigh) ^ low ^ high;
    _wordLow = (low ^ (middle << 16)) & 0xffffffff;
    _wordHigh = high ^ (middle >>> 16);
  }

  /// The 31-bit carry-less product of two 16-bit values.
  ///
  /// Each operand is split into the bits at positions 0, 1 and 2 modulo 3.
  /// In the integer product of two such parts, at most six partial products
  /// land on the same position, so their sum fits in the three bits before
  /// the next position of that group and its lowest bit is the carry-less
  /// result.
  static int _multiply16(int x, int y) {
    final x0 = x & 0x9249;
    final x1 = x & 0x2492;
    final x2 = x & 0x4924;
    final y0 = y & 0x9249;
    final y1 = y & 0x2492;
    final y2 = y & 0x4924;
    final z0 = (x0 * y0) ^ (x1 * y2) ^ (x2 * y1);
    final z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y2);
    final z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0);
    return (z0 & 0x49249249) | (z1 & 0x92492492) | (z2 & 0x24924924);
  }
}
