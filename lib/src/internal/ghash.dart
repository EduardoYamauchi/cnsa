import 'dart:typed_data';

/// Multiplication by the hash subkey H in GF(2^128), the core of GHASH
/// (NIST SP 800-38D, section 6.3), without table lookups.
///
/// The usual fast implementations index a table with bits of the running
/// hash, which is secret, so their timing depends on the processor cache.
/// This one keeps 32 copies of H, shifted by 0 to 31 bits, made once per
/// key. Each bit of the block selects one of those copies through a mask
/// of all ones or zero, and the selected copies are combined with
/// exclusive-or. Every copy is read for every block, at addresses that do
/// not depend on the data, and nothing branches on the data.
///
/// Up to 1.1.3 the product was built from integer multiplications on bits
/// spread three positions apart. The timing check found that version
/// slower or faster for some blocks than for others on AMD EPYC
/// processors. 1.2.0 built it from shifts and masks of 32-bit word
/// products, and 1.3.0 from the shifted copies of H, which takes about half
/// the operations. See risk R-17 of `doc/SECURITY_REVIEW.md`.
///
/// The copies of H are 32-bit words and every mask is all ones or zero, so
/// no value here exceeds 32 bits and the code behaves the same on the Dart
/// VM and on the web.
final class GhashKey {
  /// Prepares multiplication by the 16-byte hash subkey [h].
  GhashKey(Uint8List h) {
    final view = ByteData.sublistView(h);
    final h0 = view.getUint32(12);
    final h1 = view.getUint32(8);
    final h2 = view.getUint32(4);
    final h3 = view.getUint32(0);
    final shifted = _shifted;
    for (var i = 0; i < 32; i++) {
      // H shifted up by i bits takes five words. The shift by 32 - i is
      // left out for i = 0, where it would move a whole word.
      final carry = i == 0 ? 0 : 32 - i;
      final words = [
        h0 << i,
        (h1 << i) | (carry == 0 ? 0 : h0 >>> carry),
        (h2 << i) | (carry == 0 ? 0 : h1 >>> carry),
        (h3 << i) | (carry == 0 ? 0 : h2 >>> carry),
        carry == 0 ? 0 : h3 >>> carry,
      ];
      for (var j = 0; j < 5; j++) {
        shifted[5 * i + j] = words[j] & 0xffffffff;
      }
    }
  }

  // H shifted up by i bits, as five words least significant first, at
  // 5 * i to 5 * i + 4.
  final Uint32List _shifted = Uint32List(160);

  final Uint32List _product = Uint32List(8);

  /// Replaces the 16-byte block [y] with `y * H`.
  void multiply(Uint8List y) {
    final view = ByteData.sublistView(y);
    final a0 = view.getUint32(12);
    final a1 = view.getUint32(8);
    final a2 = view.getUint32(4);
    final a3 = view.getUint32(0);

    // Bit i of word k of the block adds H shifted up by 32 * k + i bits.
    // One pass over i serves the four words, which share the copy of H.
    final shifted = _shifted;
    var c0 = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0, c5 = 0, c6 = 0, c7 = 0;
    for (var i = 0; i < 32; i++) {
      final m0 = -((a0 >>> i) & 1);
      final m1 = -((a1 >>> i) & 1);
      final m2 = -((a2 >>> i) & 1);
      final m3 = -((a3 >>> i) & 1);
      final s0 = shifted[5 * i];
      final s1 = shifted[5 * i + 1];
      final s2 = shifted[5 * i + 2];
      final s3 = shifted[5 * i + 3];
      final s4 = shifted[5 * i + 4];
      c0 ^= s0 & m0;
      c1 ^= (s1 & m0) ^ (s0 & m1);
      c2 ^= (s2 & m0) ^ (s1 & m1) ^ (s0 & m2);
      c3 ^= (s3 & m0) ^ (s2 & m1) ^ (s1 & m2) ^ (s0 & m3);
      c4 ^= (s4 & m0) ^ (s3 & m1) ^ (s2 & m2) ^ (s1 & m3);
      c5 ^= (s4 & m1) ^ (s3 & m2) ^ (s2 & m3);
      c6 ^= (s4 & m2) ^ (s3 & m3);
      c7 ^= s4 & m3;
    }
    // GCM numbers the bits of a block from the most significant end. Read
    // as ordinary integers the operands are therefore bit-reversed, and so
    // is their 255-bit product, which has to move up by one bit to line up
    // with the 256-bit result.
    final z = _product;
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
}
