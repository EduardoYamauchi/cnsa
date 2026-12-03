// SHA-256 is not a general purpose hash of CNSA 2.0, but LMS is built on it.
// cnsa-audit: ignore-file

import 'dart:typed_data';

const int _mask32 = 0xffffffff;

/// Initial hash value of SHA-256 (FIPS 180-4, section 5.3.3).
const List<int> _initialState = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, //
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19, //
];

/// Round constants of SHA-256 (FIPS 180-4, section 4.2.2).
const List<int> _roundConstants = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, //
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, //
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, //
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, //
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, //
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, //
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, //
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, //
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, //
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, //
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, //
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, //
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, //
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, //
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, //
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2, //
];

/// SHA-256 (FIPS 180-4), kept internal.
///
/// CNSA 2.0 does not list SHA-256 as a general purpose hash, so the package
/// does not export it. It exists because the LMS signature scheme of
/// SP 800-208 is defined over SHA-256 and its 192-bit truncation.
final class Sha256 {
  /// Creates a hash with nothing absorbed yet.
  Sha256() {
    _state.setAll(0, _initialState);
  }

  /// Number of input bytes consumed by one compression step.
  static const int blockLength = 64;

  /// Length of the full digest in bytes.
  static const int digestLength = 32;

  final Uint32List _state = Uint32List(8);
  final Uint32List _schedule = Uint32List(64);
  final Uint8List _block = Uint8List(blockLength);

  int _blockOffset = 0;
  int _messageLength = 0;

  /// Hashes the concatenation of [parts] and returns the first [length]
  /// bytes of the digest.
  static Uint8List hash(List<List<int>> parts, [int length = digestLength]) {
    final engine = Sha256();
    for (final part in parts) {
      engine.update(part);
    }
    return engine.digest(length);
  }

  /// Feeds more message bytes into the hash.
  void update(List<int> data) {
    _messageLength += data.length;
    for (var i = 0; i < data.length; i++) {
      _block[_blockOffset++] = data[i];
      if (_blockOffset == blockLength) {
        _compress();
        _blockOffset = 0;
      }
    }
  }

  /// Finishes the computation and returns the first [length] bytes of the
  /// digest. The instance must not be used again afterwards.
  Uint8List digest([int length = digestLength]) {
    // Padding: a single 1 bit, zeros, then the message length in bits as a
    // 64-bit big-endian integer.
    _block[_blockOffset++] = 0x80;
    if (_blockOffset > blockLength - 8) {
      _block.fillRange(_blockOffset, blockLength, 0);
      _compress();
      _blockOffset = 0;
    }
    _block.fillRange(_blockOffset, blockLength - 8, 0);
    final view = ByteData.sublistView(_block);
    view.setUint32(blockLength - 8, _messageLength ~/ 0x20000000);
    view.setUint32(blockLength - 4, (_messageLength * 8) & _mask32);
    _compress();

    final words = ByteData(digestLength);
    for (var i = 0; i < 8; i++) {
      words.setUint32(4 * i, _state[i]);
    }
    return Uint8List.fromList(Uint8List.sublistView(words, 0, length));
  }

  /// Runs the SHA-256 compression function on the buffered block
  /// (FIPS 180-4, section 6.2.2).
  void _compress() {
    final w = _schedule;
    final view = ByteData.sublistView(_block);
    for (var t = 0; t < 16; t++) {
      w[t] = view.getUint32(4 * t);
    }
    for (var t = 16; t < 64; t++) {
      final x = w[t - 15];
      final y = w[t - 2];
      final small0 = _rotateRight(x, 7) ^ _rotateRight(x, 18) ^ (x >>> 3);
      final small1 = _rotateRight(y, 17) ^ _rotateRight(y, 19) ^ (y >>> 10);
      // Storing into the Uint32List reduces the sum modulo 2^32.
      w[t] = small1 + w[t - 7] + small0 + w[t - 16];
    }

    var a = _state[0];
    var b = _state[1];
    var c = _state[2];
    var d = _state[3];
    var e = _state[4];
    var f = _state[5];
    var g = _state[6];
    var h = _state[7];

    for (var t = 0; t < 64; t++) {
      final big1 =
          _rotateRight(e, 6) ^ _rotateRight(e, 11) ^ _rotateRight(e, 25);
      final choice = (e & f) ^ ((e ^ _mask32) & g);
      final t1 = h + big1 + choice + _roundConstants[t] + w[t];
      final big0 =
          _rotateRight(a, 2) ^ _rotateRight(a, 13) ^ _rotateRight(a, 22);
      final majority = (a & b) ^ (a & c) ^ (b & c);
      final t2 = big0 + majority;
      h = g;
      g = f;
      f = e;
      e = (d + t1) & _mask32;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & _mask32;
    }

    _state[0] += a;
    _state[1] += b;
    _state[2] += c;
    _state[3] += d;
    _state[4] += e;
    _state[5] += f;
    _state[6] += g;
    _state[7] += h;
  }

  /// Rotates the 32-bit word [x] right by [count] bits.
  static int _rotateRight(int x, int count) =>
      ((x >>> count) | (x << (32 - count))) & _mask32;
}
