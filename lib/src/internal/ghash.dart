import 'dart:typed_data';

/// Multiplication by the hash subkey H in GF(2^128), the core of GHASH
/// (NIST SP 800-38D, section 6.3), without table lookups.
///
/// The usual fast implementations index a table with bits of the running
/// hash, which is secret, so their timing depends on the processor cache.
/// This one turns each of the 128 bits of H into a mask of all ones or
/// zero, once per key. The block is shifted up one bit at a time, and each
/// mask selects the shifted block for its place in the 256-bit product,
/// which is combined with exclusive-or. The block only goes through shifts,
/// AND and exclusive-or. It never selects anything and never indexes a
/// table, and nothing branches on it.
///
/// Up to 1.1.3 the product was built from integer multiplications on bits
/// spread three positions apart. 1.2.0 built 32-bit word products from
/// shifts and masks, with the masks taken from H. A faster version whose
/// masks came from the block was flagged on an AMD EPYC 9V74 in testing,
/// like the code of 1.1.3, and was not released. This one takes its masks
/// from H, as 1.2.0 did, in about half the operations. See risk R-17 of
/// `doc/SECURITY_REVIEW.md`.
///
/// The masks and the shifted block are 32-bit words, so no value here
/// exceeds 32 bits and the code behaves the same on the Dart VM and on the
/// web.
final class GhashKey {
  /// Prepares multiplication by the 16-byte hash subkey [h].
  GhashKey(Uint8List h) {
    final view = ByteData.sublistView(h);
    final words = [
      view.getUint32(12),
      view.getUint32(8),
      view.getUint32(4),
      view.getUint32(0),
    ];
    for (var k = 0; k < 4; k++) {
      for (var i = 0; i < 32; i++) {
        _masks[32 * k + i] = -((words[k] >>> i) & 1) & 0xffffffff;
      }
    }
  }

  // Bit i of word k of H, least significant word first, as a mask of all
  // ones or zero at 32 * k + i.
  final Uint32List _masks = Uint32List(128);

  final Uint32List _product = Uint32List(8);

  /// Replaces the 16-byte block [y] with `y * H`.
  void multiply(Uint8List y) {
    final view = ByteData.sublistView(y);
    // The block shifted up by i bits, five words, least significant first.
    var t0 = view.getUint32(12);
    var t1 = view.getUint32(8);
    var t2 = view.getUint32(4);
    var t3 = view.getUint32(0);
    var t4 = 0;

    // Bit i of word k of H adds the block shifted up by 32 * k + i bits.
    // One pass over i serves the four words of H, which share the shift.
    final masks = _masks;
    var c0 = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0, c5 = 0, c6 = 0, c7 = 0;
    for (var i = 0; i < 32; i++) {
      final m0 = masks[i];
      final m1 = masks[32 + i];
      final m2 = masks[64 + i];
      final m3 = masks[96 + i];
      c0 ^= t0 & m0;
      c1 ^= (t1 & m0) ^ (t0 & m1);
      c2 ^= (t2 & m0) ^ (t1 & m1) ^ (t0 & m2);
      c3 ^= (t3 & m0) ^ (t2 & m1) ^ (t1 & m2) ^ (t0 & m3);
      c4 ^= (t4 & m0) ^ (t3 & m1) ^ (t2 & m2) ^ (t1 & m3);
      c5 ^= (t4 & m1) ^ (t3 & m2) ^ (t2 & m3);
      c6 ^= (t4 & m2) ^ (t3 & m3);
      c7 ^= t4 & m3;
      t4 = ((t4 << 1) | (t3 >>> 31)) & 0xffffffff;
      t3 = ((t3 << 1) | (t2 >>> 31)) & 0xffffffff;
      t2 = ((t2 << 1) | (t1 >>> 31)) & 0xffffffff;
      t1 = ((t1 << 1) | (t0 >>> 31)) & 0xffffffff;
      t0 = (t0 << 1) & 0xffffffff;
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
