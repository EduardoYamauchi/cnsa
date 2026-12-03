import 'dart:typed_data';

/// The AES S-box (FIPS 197, section 5.1.1), computed once at start-up.
///
/// It is derived from its definition, the multiplicative inverse in GF(2^8)
/// followed by an affine transformation, so there is no hand-typed table to
/// get wrong.
final Uint8List _sbox = _buildSbox();

Uint8List _buildSbox() {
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

/// Multiplies [value] by x in GF(2^8) modulo the AES polynomial.
int _xtime(int value) => ((value << 1) ^ ((value >> 7) * 0x1b)) & 0xff;

/// The AES-256 forward cipher (FIPS 197).
///
/// Only encryption of a single block is provided because that is all GCM
/// needs. The implementation favours readability over speed and follows the
/// structure of the standard: SubBytes, ShiftRows, MixColumns, AddRoundKey.
final class Aes256 {
  /// Expands a 32-byte [key] into the 15 round keys.
  Aes256(Uint8List key) : _roundKeys = _expandKey(key);

  /// Key length in bytes.
  static const int keyLength = 32;

  /// Block length in bytes.
  static const int blockLength = 16;

  static const int _rounds = 14;

  final Uint8List _roundKeys;
  final Uint8List _state = Uint8List(blockLength);
  final Uint8List _shifted = Uint8List(blockLength);

  /// Key expansion for a 256-bit key (FIPS 197, section 5.2).
  static Uint8List _expandKey(Uint8List key) {
    assert(key.length == keyLength);
    const wordsInKey = 8;
    const totalWords = 4 * (_rounds + 1);
    final w = Uint8List(4 * totalWords)..setAll(0, key);
    var roundConstant = 1;
    for (var i = wordsInKey; i < totalWords; i++) {
      var t0 = w[4 * i - 4];
      var t1 = w[4 * i - 3];
      var t2 = w[4 * i - 2];
      var t3 = w[4 * i - 1];
      if (i % wordsInKey == 0) {
        // RotWord, SubWord, then add the round constant.
        final rotated = t0;
        t0 = _sbox[t1] ^ roundConstant;
        t1 = _sbox[t2];
        t2 = _sbox[t3];
        t3 = _sbox[rotated];
        roundConstant = _xtime(roundConstant);
      } else if (i % wordsInKey == 4) {
        t0 = _sbox[t0];
        t1 = _sbox[t1];
        t2 = _sbox[t2];
        t3 = _sbox[t3];
      }
      final previous = 4 * (i - wordsInKey);
      w[4 * i] = w[previous] ^ t0;
      w[4 * i + 1] = w[previous + 1] ^ t1;
      w[4 * i + 2] = w[previous + 2] ^ t2;
      w[4 * i + 3] = w[previous + 3] ^ t3;
    }
    return w;
  }

  /// Encrypts the 16-byte block at [input] and writes the result to [output].
  ///
  /// [input] and [output] may be the same list.
  void encryptBlock(Uint8List input, Uint8List output) {
    final s = _state;
    final t = _shifted;
    final keys = _roundKeys;

    for (var i = 0; i < 16; i++) {
      s[i] = input[i] ^ keys[i];
    }

    for (var round = 1; round <= _rounds; round++) {
      // SubBytes and ShiftRows together: row r moves r columns to the left.
      for (var column = 0; column < 4; column++) {
        for (var row = 0; row < 4; row++) {
          t[4 * column + row] = _sbox[s[4 * ((column + row) & 3) + row]];
        }
      }

      final roundKey = 16 * round;
      if (round == _rounds) {
        // The last round has no MixColumns.
        for (var i = 0; i < 16; i++) {
          s[i] = t[i] ^ keys[roundKey + i];
        }
        break;
      }

      // MixColumns followed by AddRoundKey.
      for (var column = 0; column < 16; column += 4) {
        final a0 = t[column];
        final a1 = t[column + 1];
        final a2 = t[column + 2];
        final a3 = t[column + 3];
        final all = a0 ^ a1 ^ a2 ^ a3;
        s[column] = a0 ^ all ^ _xtime(a0 ^ a1) ^ keys[roundKey + column];
        s[column + 1] =
            a1 ^ all ^ _xtime(a1 ^ a2) ^ keys[roundKey + column + 1];
        s[column + 2] =
            a2 ^ all ^ _xtime(a2 ^ a3) ^ keys[roundKey + column + 2];
        s[column + 3] =
            a3 ^ all ^ _xtime(a3 ^ a0) ^ keys[roundKey + column + 3];
      }
    }

    output.setRange(0, 16, s);
  }
}
