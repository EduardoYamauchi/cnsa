import 'dart:typed_data';

const int _mask32 = 0xffffffff;

/// The AES-256 forward cipher (FIPS 197), without table lookups.
///
/// A classic implementation looks up the S-box with a secret byte as the
/// index, and the time of that lookup depends on the processor cache. This
/// one is bit-sliced instead: the state is stored as eight 32-bit words, one
/// per bit position, and every step is a fixed sequence of AND, XOR and
/// shift operations that does not depend on the data.
///
/// Word `i` holds bit `i` of every state byte. Byte `j` of the first block
/// sits at bit `j` of each word and byte `j` of the second block at bit
/// `16 + j`, so two blocks are encrypted for the price of one. Within a
/// block, byte `j` is row `j mod 4` of column `j div 4`, as in the standard.
///
/// Only encryption is provided because that is all GCM needs.
final class Aes256 {
  /// Expands a 32-byte [key] into the 15 round keys.
  Aes256(Uint8List key) {
    assert(key.length == keyLength);
    _expandKey(key);
  }

  /// Key length in bytes.
  static const int keyLength = 32;

  /// Block length in bytes.
  static const int blockLength = 16;

  static const int _rounds = 14;

  /// The round keys in bit-sliced form, eight words per round, with the same
  /// key in both block positions.
  final Uint32List _roundKeys = Uint32List(8 * (_rounds + 1));

  final Uint32List _state = Uint32List(8);
  final Uint8List _pair = Uint8List(2 * blockLength);

  /// Key expansion for a 256-bit key (FIPS 197, section 5.2).
  void _expandKey(Uint8List key) {
    const wordsInKey = 8;
    const totalWords = 4 * (_rounds + 1);
    final w = Uint8List(4 * totalWords)..setAll(0, key);
    final word = Uint8List(4);
    final planes = Uint32List(8);
    var roundConstant = 1;
    for (var i = wordsInKey; i < totalWords; i++) {
      word.setRange(0, 4, w, 4 * i - 4);
      final position = i & (wordsInKey - 1);
      if (position == 0) {
        // RotWord, SubWord, then add the round constant.
        final first = word[0];
        word[0] = word[1];
        word[1] = word[2];
        word[2] = word[3];
        word[3] = first;
        _substitute(word, planes);
        word[0] ^= roundConstant;
        roundConstant =
            ((roundConstant << 1) ^ ((roundConstant >> 7) * 0x1b)) & 0xff;
      } else if (position == 4) {
        _substitute(word, planes);
      }
      final previous = 4 * (i - wordsInKey);
      for (var b = 0; b < 4; b++) {
        w[4 * i + b] = w[previous + b] ^ word[b];
      }
    }
    for (var round = 0; round <= _rounds; round++) {
      aesPack(w, blockLength * round, blockLength, planes);
      for (var i = 0; i < 8; i++) {
        _roundKeys[8 * round + i] = planes[i] | (planes[i] << 16);
      }
    }
  }

  /// Applies the S-box to the four bytes of [word], in place.
  static void _substitute(Uint8List word, Uint32List planes) {
    aesPack(word, 0, 4, planes);
    aesSubBytes(planes);
    aesUnpack(planes, word, 0, 4);
  }

  /// Encrypts the 16-byte block at [input] and writes the result to [output].
  ///
  /// [input] and [output] may be the same list.
  void encryptBlock(Uint8List input, Uint8List output) {
    _pair
      ..setRange(0, blockLength, input)
      ..fillRange(blockLength, 2 * blockLength, 0);
    encryptTwoBlocks(_pair, _pair);
    output.setRange(0, blockLength, _pair);
  }

  /// Encrypts the two consecutive 16-byte blocks at [input] and writes the
  /// 32 bytes of the result to [output].
  ///
  /// [input] and [output] may be the same list.
  void encryptTwoBlocks(Uint8List input, Uint8List output) {
    final q = _state;
    aesPack(input, 0, 2 * blockLength, q);
    _addRoundKey(q, 0);
    for (var round = 1; round < _rounds; round++) {
      aesSubBytes(q);
      _shiftRows(q);
      _mixColumns(q);
      _addRoundKey(q, round);
    }
    // The last round has no MixColumns.
    aesSubBytes(q);
    _shiftRows(q);
    _addRoundKey(q, _rounds);
    aesUnpack(q, output, 0, 2 * blockLength);
  }

  void _addRoundKey(Uint32List q, int round) {
    final keys = _roundKeys;
    final offset = 8 * round;
    for (var i = 0; i < 8; i++) {
      q[i] ^= keys[offset + i];
    }
  }
}

/// Spreads [count] bytes of [bytes], starting at [offset], over the eight
/// bit planes [q]. Byte `j` goes to bit `j` of every plane.
void aesPack(Uint8List bytes, int offset, int count, Uint32List q) {
  var q0 = 0;
  var q1 = 0;
  var q2 = 0;
  var q3 = 0;
  var q4 = 0;
  var q5 = 0;
  var q6 = 0;
  var q7 = 0;
  for (var j = 0; j < count; j++) {
    final b = bytes[offset + j];
    q0 |= (b & 1) << j;
    q1 |= ((b >> 1) & 1) << j;
    q2 |= ((b >> 2) & 1) << j;
    q3 |= ((b >> 3) & 1) << j;
    q4 |= ((b >> 4) & 1) << j;
    q5 |= ((b >> 5) & 1) << j;
    q6 |= ((b >> 6) & 1) << j;
    q7 |= (b >> 7) << j;
  }
  q[0] = q0;
  q[1] = q1;
  q[2] = q2;
  q[3] = q3;
  q[4] = q4;
  q[5] = q5;
  q[6] = q6;
  q[7] = q7;
}

/// Reverses [aesPack]: gathers [count] bytes from the bit planes [q] into
/// [bytes], starting at [offset].
void aesUnpack(Uint32List q, Uint8List bytes, int offset, int count) {
  final q0 = q[0];
  final q1 = q[1];
  final q2 = q[2];
  final q3 = q[3];
  final q4 = q[4];
  final q5 = q[5];
  final q6 = q[6];
  final q7 = q[7];
  for (var j = 0; j < count; j++) {
    bytes[offset + j] =
        ((q0 >>> j) & 1) |
        (((q1 >>> j) & 1) << 1) |
        (((q2 >>> j) & 1) << 2) |
        (((q3 >>> j) & 1) << 3) |
        (((q4 >>> j) & 1) << 4) |
        (((q5 >>> j) & 1) << 5) |
        (((q6 >>> j) & 1) << 6) |
        (((q7 >>> j) & 1) << 7);
  }
}

/// Applies the AES S-box (FIPS 197, section 5.1.1) to every byte held in the
/// bit planes [q].
///
/// This is the 113-gate circuit of Boyar and Peralta, "A new combinational
/// logic minimization technique with applications to cryptology"
/// (https://eprint.iacr.org/2009/191). The circuit numbers bits from the
/// most significant, so `x0` is plane 7. The tests check it against the
/// definition of the S-box for all 256 inputs.
void aesSubBytes(Uint32List q) {
  final x0 = q[7];
  final x1 = q[6];
  final x2 = q[5];
  final x3 = q[4];
  final x4 = q[3];
  final x5 = q[2];
  final x6 = q[1];
  final x7 = q[0];

  // Top linear layer.
  final y14 = x3 ^ x5;
  final y13 = x0 ^ x6;
  final y9 = x0 ^ x3;
  final y8 = x0 ^ x5;
  final t0 = x1 ^ x2;
  final y1 = t0 ^ x7;
  final y4 = y1 ^ x3;
  final y12 = y13 ^ y14;
  final y2 = y1 ^ x0;
  final y5 = y1 ^ x6;
  final y3 = y5 ^ y8;
  final t1 = x4 ^ y12;
  final y15 = t1 ^ x5;
  final y20 = t1 ^ x1;
  final y6 = y15 ^ x7;
  final y10 = y15 ^ t0;
  final y11 = y20 ^ y9;
  final y7 = x7 ^ y11;
  final y17 = y10 ^ y11;
  final y19 = y10 ^ y8;
  final y16 = t0 ^ y11;
  final y21 = y13 ^ y16;
  final y18 = x0 ^ y16;

  // Shared non-linear layer: the inversion in GF(2^8).
  final t2 = y12 & y15;
  final t3 = y3 & y6;
  final t4 = t3 ^ t2;
  final t5 = y4 & x7;
  final t6 = t5 ^ t2;
  final t7 = y13 & y16;
  final t8 = y5 & y1;
  final t9 = t8 ^ t7;
  final t10 = y2 & y7;
  final t11 = t10 ^ t7;
  final t12 = y9 & y11;
  final t13 = y14 & y17;
  final t14 = t13 ^ t12;
  final t15 = y8 & y10;
  final t16 = t15 ^ t12;
  final t17 = t4 ^ t14;
  final t18 = t6 ^ t16;
  final t19 = t9 ^ t14;
  final t20 = t11 ^ t16;
  final t21 = t17 ^ y20;
  final t22 = t18 ^ y19;
  final t23 = t19 ^ y21;
  final t24 = t20 ^ y18;

  final t25 = t21 ^ t22;
  final t26 = t21 & t23;
  final t27 = t24 ^ t26;
  final t28 = t25 & t27;
  final t29 = t28 ^ t22;
  final t30 = t23 ^ t24;
  final t31 = t22 ^ t26;
  final t32 = t31 & t30;
  final t33 = t32 ^ t24;
  final t34 = t23 ^ t33;
  final t35 = t27 ^ t33;
  final t36 = t24 & t35;
  final t37 = t36 ^ t34;
  final t38 = t27 ^ t36;
  final t39 = t29 & t38;
  final t40 = t25 ^ t39;

  final t41 = t40 ^ t37;
  final t42 = t29 ^ t33;
  final t43 = t29 ^ t40;
  final t44 = t33 ^ t37;
  final t45 = t42 ^ t41;
  final z0 = t44 & y15;
  final z1 = t37 & y6;
  final z2 = t33 & x7;
  final z3 = t43 & y16;
  final z4 = t40 & y1;
  final z5 = t29 & y7;
  final z6 = t42 & y11;
  final z7 = t45 & y17;
  final z8 = t41 & y10;
  final z9 = t44 & y12;
  final z10 = t37 & y3;
  final z11 = t33 & y4;
  final z12 = t43 & y13;
  final z13 = t40 & y5;
  final z14 = t29 & y2;
  final z15 = t42 & y9;
  final z16 = t45 & y14;
  final z17 = t41 & y8;

  // Bottom linear layer.
  final t46 = z15 ^ z16;
  final t47 = z10 ^ z11;
  final t48 = z5 ^ z13;
  final t49 = z9 ^ z10;
  final t50 = z2 ^ z12;
  final t51 = z2 ^ z5;
  final t52 = z7 ^ z8;
  final t53 = z0 ^ z3;
  final t54 = z6 ^ z7;
  final t55 = z16 ^ z17;
  final t56 = z12 ^ t48;
  final t57 = t50 ^ t53;
  final t58 = z4 ^ t46;
  final t59 = z3 ^ t54;
  final t60 = t46 ^ t57;
  final t61 = z14 ^ t57;
  final t62 = t52 ^ t58;
  final t63 = t49 ^ t58;
  final t64 = z4 ^ t59;
  final t65 = t61 ^ t62;
  final t66 = z1 ^ t63;
  final s0 = t59 ^ t63;
  final s6 = t56 ^ t62 ^ _mask32;
  final s7 = t48 ^ t60 ^ _mask32;
  final t67 = t64 ^ t65;
  final s3 = t53 ^ t66;
  final s4 = t51 ^ t66;
  final s5 = t47 ^ t65;
  final s1 = t64 ^ s3 ^ _mask32;
  final s2 = t55 ^ t67 ^ _mask32;

  q[7] = s0;
  q[6] = s1;
  q[5] = s2;
  q[4] = s3;
  q[3] = s4;
  q[2] = s5;
  q[1] = s6;
  q[0] = s7;
}

/// ShiftRows (FIPS 197, section 5.1.2): row `r` moves `r` columns to the
/// left. In each plane a row is every fourth bit and a column is a group of
/// four bits, so the move is a rotation of the row by `4 * r` bits within
/// its 16-bit block.
void _shiftRows(Uint32List q) {
  for (var i = 0; i < 8; i++) {
    final x = q[i];
    q[i] =
        (x & 0x11111111) |
        ((x >>> 4) & 0x02220222) |
        ((x << 12) & 0x20002000) |
        ((x >>> 8) & 0x00440044) |
        ((x << 8) & 0x44004400) |
        ((x >>> 12) & 0x00080008) |
        ((x << 4) & 0x88808880);
  }
}

/// MixColumns (FIPS 197, section 5.1.3).
///
/// With `b` the byte one row below `a` in the same column, the new byte is
/// `2 * (a + b) + b + c + d`, where `c` and `d` are two and three rows
/// below. Doubling in GF(2^8) moves each plane up by one and folds plane 7
/// back into planes 0, 1, 3 and 4.
void _mixColumns(Uint32List q) {
  final b0 = _nextRow(q[0]);
  final b1 = _nextRow(q[1]);
  final b2 = _nextRow(q[2]);
  final b3 = _nextRow(q[3]);
  final b4 = _nextRow(q[4]);
  final b5 = _nextRow(q[5]);
  final b6 = _nextRow(q[6]);
  final b7 = _nextRow(q[7]);
  final t0 = q[0] ^ b0;
  final t1 = q[1] ^ b1;
  final t2 = q[2] ^ b2;
  final t3 = q[3] ^ b3;
  final t4 = q[4] ^ b4;
  final t5 = q[5] ^ b5;
  final t6 = q[6] ^ b6;
  final t7 = q[7] ^ b7;
  q[0] = t7 ^ b0 ^ _twoRowsDown(t0);
  q[1] = t0 ^ t7 ^ b1 ^ _twoRowsDown(t1);
  q[2] = t1 ^ b2 ^ _twoRowsDown(t2);
  q[3] = t2 ^ t7 ^ b3 ^ _twoRowsDown(t3);
  q[4] = t3 ^ t7 ^ b4 ^ _twoRowsDown(t4);
  q[5] = t4 ^ b5 ^ _twoRowsDown(t5);
  q[6] = t5 ^ b6 ^ _twoRowsDown(t6);
  q[7] = t6 ^ b7 ^ _twoRowsDown(t7);
}

/// Moves every bit of [x] to the position of the byte one row above it, so
/// each byte sees its neighbour one row below.
int _nextRow(int x) => ((x >>> 1) & 0x77777777) | ((x << 3) & 0x88888888);

/// Like [_nextRow] applied twice.
int _twoRowsDown(int x) => ((x >>> 2) & 0x33333333) | ((x << 2) & 0xcccccccc);
