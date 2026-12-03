import 'dart:typed_data';

import 'errors.dart';
import 'internal/aes256.dart';
import 'internal/bytes.dart';

const int _mask32 = 0xffffffff;

/// Reduction constants for shifting a GHASH accumulator right by four bits.
///
/// Entry `i` is the value to fold back into the top 16 bits when the four
/// bits `i` fall off the low end (NIST SP 800-38D, section 6.3, with the
/// reduction polynomial `x^128 + x^7 + x^2 + x + 1`).
const List<int> _reduction = [
  0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0, //
  0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0, //
];

/// AES-256 in Galois/Counter Mode (FIPS 197 and NIST SP 800-38D).
///
/// GCM is an authenticated cipher: it keeps the plaintext confidential and
/// detects any change to the ciphertext or to the associated data.
///
/// This class fixes the choices that are easy to get wrong. The key is always
/// 256 bits as CNSA 2.0 requires, the nonce is always 96 bits and the tag is
/// always 128 bits.
///
/// ```dart
/// final key = Aes256Gcm.generateKey();
/// final cipher = Aes256Gcm(key);
///
/// final nonce = Aes256Gcm.generateNonce();
/// final sealed = cipher.seal(nonce: nonce, plaintext: message);
/// final opened = cipher.open(nonce: nonce, ciphertext: sealed);
/// ```
///
/// **Never use the same nonce twice with the same key.** A repeated nonce
/// reveals the XOR of the two plaintexts and lets an attacker forge messages.
/// Random nonces from [generateNonce] are safe for up to 2^32 messages per
/// key (NIST SP 800-38D, section 8.3). Rotate the key before that.
final class Aes256Gcm {
  /// Creates a cipher for the 32-byte [key].
  ///
  /// Throws [InvalidKeyException] if the key is not exactly 32 bytes long.
  Aes256Gcm(Uint8List key) : _cipher = Aes256(_checkKey(key)) {
    _buildGhashTable();
  }

  /// Key length in bytes.
  static const int keyLength = 32;

  /// Nonce length in bytes.
  static const int nonceLength = 12;

  /// Authentication tag length in bytes.
  static const int tagLength = 16;

  /// Largest plaintext GCM can encrypt under one nonce, in bytes.
  static const int maxPlaintextLength = 0xfffffffe0;

  final Aes256 _cipher;

  /// Multiples of the hash subkey H by every 4-bit value, four words each.
  final Uint32List _ghashTable = Uint32List(64);

  /// Returns a fresh random 256-bit key.
  static Uint8List generateKey() => secureRandomBytes(keyLength);

  /// Returns a fresh random 96-bit nonce.
  static Uint8List generateNonce() => secureRandomBytes(nonceLength);

  /// Encrypts [plaintext] and returns the ciphertext followed by the 16-byte
  /// authentication tag.
  ///
  /// [associatedData] is authenticated but not encrypted. Pass the same value
  /// to [open]. Use it for headers that must travel in the clear.
  ///
  /// The [nonce] must be 12 bytes long and must never repeat for this key.
  ///
  /// Throws [ArgumentError] if the nonce has the wrong length or the plaintext
  /// is longer than [maxPlaintextLength].
  Uint8List seal({
    required Uint8List nonce,
    required Uint8List plaintext,
    Uint8List? associatedData,
  }) {
    _checkNonce(nonce);
    if (plaintext.length > maxPlaintextLength) {
      throw ArgumentError.value(
        plaintext.length,
        'plaintext.length',
        'GCM cannot encrypt more than $maxPlaintextLength bytes per nonce',
      );
    }
    final output = Uint8List(plaintext.length + tagLength);
    _applyKeystream(nonce, plaintext, output);
    final tag = _computeTag(
      nonce,
      associatedData,
      Uint8List.sublistView(output, 0, plaintext.length),
    );
    output.setRange(plaintext.length, output.length, tag);
    return output;
  }

  /// Verifies and decrypts the output of [seal].
  ///
  /// [ciphertext] is the encrypted message followed by its 16-byte tag.
  /// [nonce] and [associatedData] must match the values passed to [seal].
  ///
  /// Throws [AuthenticationException] if anything was altered or the key is
  /// wrong. No plaintext is returned in that case.
  ///
  /// Throws [ArgumentError] if the nonce has the wrong length.
  Uint8List open({
    required Uint8List nonce,
    required Uint8List ciphertext,
    Uint8List? associatedData,
  }) {
    _checkNonce(nonce);
    if (ciphertext.length < tagLength) {
      throw const AuthenticationException(
        'Ciphertext is shorter than the authentication tag.',
      );
    }
    final bodyLength = ciphertext.length - tagLength;
    final body = Uint8List.sublistView(ciphertext, 0, bodyLength);
    final receivedTag = Uint8List.sublistView(ciphertext, bodyLength);
    final expectedTag = _computeTag(nonce, associatedData, body);
    if (!constantTimeEquals(receivedTag, expectedTag)) {
      throw const AuthenticationException('Authentication tag does not match.');
    }
    final plaintext = Uint8List(bodyLength);
    _applyKeystream(nonce, body, plaintext);
    return plaintext;
  }

  static Uint8List _checkKey(Uint8List key) {
    if (key.length != keyLength) {
      throw InvalidKeyException(
        'AES-256 needs a $keyLength-byte key, got ${key.length} bytes.',
      );
    }
    return key;
  }

  static void _checkNonce(Uint8List nonce) {
    if (nonce.length != nonceLength) {
      throw ArgumentError.value(
        nonce.length,
        'nonce.length',
        'The nonce must be exactly $nonceLength bytes long',
      );
    }
  }

  /// XORs [input] with the CTR keystream and writes the result to [output].
  ///
  /// The data counter starts at 2. Counter value 1 is reserved for the tag.
  void _applyKeystream(Uint8List nonce, Uint8List input, Uint8List output) {
    final counterBlock = Uint8List(16)..setRange(0, nonceLength, nonce);
    final counterView = ByteData.sublistView(counterBlock);
    final keystream = Uint8List(16);
    var counter = 2;
    for (var offset = 0; offset < input.length; offset += 16) {
      counterView.setUint32(12, counter++);
      _cipher.encryptBlock(counterBlock, keystream);
      final end = offset + 16 < input.length ? offset + 16 : input.length;
      for (var i = offset; i < end; i++) {
        output[i] = input[i] ^ keystream[i - offset];
      }
    }
  }

  /// Computes the tag `E(K, J0) xor GHASH(A, C)`.
  Uint8List _computeTag(
    Uint8List nonce,
    Uint8List? associatedData,
    Uint8List ciphertext,
  ) {
    final aad = associatedData ?? Uint8List(0);
    final y = Uint8List(16);
    _ghashUpdate(y, aad);
    _ghashUpdate(y, ciphertext);

    // Final block: both lengths in bits as 64-bit big-endian integers.
    final lengths = ByteData(16)
      ..setUint32(0, aad.length ~/ 0x20000000)
      ..setUint32(4, (aad.length * 8) & _mask32)
      ..setUint32(8, ciphertext.length ~/ 0x20000000)
      ..setUint32(12, (ciphertext.length * 8) & _mask32);
    _ghashUpdate(y, lengths.buffer.asUint8List());

    final j0 = Uint8List(16)
      ..setRange(0, nonceLength, nonce)
      ..[15] = 1;
    final mask = Uint8List(16);
    _cipher.encryptBlock(j0, mask);
    for (var i = 0; i < 16; i++) {
      y[i] ^= mask[i];
    }
    return y;
  }

  /// Absorbs [data] into the GHASH accumulator [y], padding the last block
  /// with zeros.
  void _ghashUpdate(Uint8List y, Uint8List data) {
    for (var offset = 0; offset < data.length; offset += 16) {
      final end = offset + 16 < data.length ? offset + 16 : data.length;
      for (var i = offset; i < end; i++) {
        y[i - offset] ^= data[i];
      }
      _multiplyByH(y);
    }
  }

  /// Precomputes `i * H` in GF(2^128) for every 4-bit `i`.
  void _buildGhashTable() {
    final h = Uint8List(16);
    _cipher.encryptBlock(h, h);
    final view = ByteData.sublistView(h);
    var v0 = view.getUint32(0);
    var v1 = view.getUint32(4);
    var v2 = view.getUint32(8);
    var v3 = view.getUint32(12);

    final table = _ghashTable;
    void store(int index) {
      table[4 * index] = v0;
      table[4 * index + 1] = v1;
      table[4 * index + 2] = v2;
      table[4 * index + 3] = v3;
    }

    // GCM numbers bits from the most significant end, so the entry for the
    // nibble 0b1000 is H itself and each halving of the index is a
    // multiplication by x, which is a right shift with reduction.
    store(8);
    for (var index = 4; index > 0; index >>= 1) {
      final carry = v3 & 1;
      v3 = ((v3 >>> 1) | (v2 << 31)) & _mask32;
      v2 = ((v2 >>> 1) | (v1 << 31)) & _mask32;
      v1 = ((v1 >>> 1) | (v0 << 31)) & _mask32;
      v0 = (v0 >>> 1) ^ (carry * 0xe1000000);
      store(index);
    }
    for (var high = 2; high <= 8; high *= 2) {
      for (var low = 1; low < high; low++) {
        for (var word = 0; word < 4; word++) {
          table[4 * (high + low) + word] =
              table[4 * high + word] ^ table[4 * low + word];
        }
      }
    }
  }

  /// Replaces [y] with `y * H` in GF(2^128), four bits at a time.
  void _multiplyByH(Uint8List y) {
    final table = _ghashTable;
    var z0 = 0;
    var z1 = 0;
    var z2 = 0;
    var z3 = 0;
    for (var i = 15; i >= 0; i--) {
      final byte = y[i];
      for (var half = 0; half < 2; half++) {
        final nibble = half == 0 ? byte & 0xf : byte >> 4;
        if (i != 15 || half != 0) {
          final dropped = z3 & 0xf;
          z3 = ((z3 >>> 4) | (z2 << 28)) & _mask32;
          z2 = ((z2 >>> 4) | (z1 << 28)) & _mask32;
          z1 = ((z1 >>> 4) | (z0 << 28)) & _mask32;
          z0 = (z0 >>> 4) ^ (_reduction[dropped] << 16);
        }
        z0 ^= table[4 * nibble];
        z1 ^= table[4 * nibble + 1];
        z2 ^= table[4 * nibble + 2];
        z3 ^= table[4 * nibble + 3];
      }
    }
    ByteData.sublistView(y)
      ..setUint32(0, z0)
      ..setUint32(4, z1)
      ..setUint32(8, z2)
      ..setUint32(12, z3);
  }
}
