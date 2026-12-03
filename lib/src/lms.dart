// The parameter sets of LMS carry the name of their hash function.
// cnsa-audit: ignore-file

import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'internal/keccak.dart';
import 'internal/sha256.dart';

/// Verification of LMS signatures (NIST SP 800-208, RFC 8554, RFC 9858).
///
/// LMS is the Leighton-Micali hash-based signature scheme. Its security
/// rests only on a hash function, which is why CNSA 2.0 approves it today
/// for signing software and firmware.
///
/// ```dart
/// final isValid = Lms.verify(publicKey, firmwareImage, signature);
/// ```
///
/// This class only verifies. An LMS private key can sign a fixed number of
/// messages, and signing twice with the same one-time key lets an attacker
/// forge signatures. SP 800-208 therefore requires key generation and
/// signing to happen inside hardware that keeps track of that state. A
/// software library cannot give that guarantee, so signing is intentionally
/// not provided.
///
/// All parameter sets of SP 800-208 are accepted: SHA-256 and SHAKE256,
/// with 256-bit or 192-bit outputs, tree heights from 5 to 25 and every
/// Winternitz width.
///
/// The formats are the single-tree LMS public key and signature of RFC 8554,
/// sections 5.3 and 5.4. The multi-tree HSS scheme is not supported. An HSS
/// public key with one level is an LMS public key after the four bytes
/// `00 00 00 01`, and its signature is an LMS signature after four zero
/// bytes.
abstract final class Lms {
  /// Returns whether [signature] is a valid LMS signature of [message] under
  /// [publicKey].
  ///
  /// A malformed signature, including one of the wrong length or of another
  /// parameter set, is reported as `false` and never as an exception.
  ///
  /// Throws [InvalidKeyException] if the public key has an unknown type
  /// code, mixes two hash functions, or has the wrong length.
  static bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature,
  ) {
    final key = _PublicKey.decode(publicKey);
    final tree = key.tree;
    final oneTime = key.oneTime;
    final n = oneTime.n;

    // Layout (RFC 8554, section 5.4): q, the LM-OTS signature made of its
    // type, C and p hash chain values, the LMS type, then the tree path.
    final typeOffset = 8 + n * (oneTime.p + 1);
    final pathOffset = typeOffset + 4;
    if (signature.length != pathOffset + tree.m * tree.h) return false;
    final view = ByteData.sublistView(signature);
    final q = view.getUint32(0);
    if (q >= tree.leafCount) return false;
    if (view.getUint32(4) != oneTime.typeCode) return false;
    if (view.getUint32(typeOffset) != tree.typeCode) return false;

    final leaf = Uint8List(4)..buffer.asByteData().setUint32(0, q);
    final candidate = _oneTimeKeyCandidate(
      oneTime,
      key.identifier,
      leaf,
      message,
      signature,
    );

    // Walk from the leaf to the root (RFC 8554, algorithm 6a).
    var nodeNumber = tree.leafCount + q;
    final number = ByteData(4)..setUint32(0, nodeNumber);
    var node = oneTime.hash([
      key.identifier,
      number.buffer.asUint8List(),
      _leafTag,
      candidate,
    ]);
    for (var level = 0; level < tree.h; level++) {
      final offset = pathOffset + level * tree.m;
      final sibling = Uint8List.sublistView(signature, offset, offset + tree.m);
      final isRightChild = nodeNumber.isOdd;
      nodeNumber >>= 1;
      number.setUint32(0, nodeNumber);
      node = oneTime.hash([
        key.identifier,
        number.buffer.asUint8List(),
        _interiorTag,
        if (isRightChild) sibling else node,
        if (isRightChild) node else sibling,
      ]);
    }
    return constantTimeEquals(node, key.root);
  }

  /// Computes the LM-OTS public key that [signature] implies for [message]
  /// (RFC 8554, algorithm 4b).
  static Uint8List _oneTimeKeyCandidate(
    _OneTimeParameters parameters,
    Uint8List identifier,
    Uint8List leaf,
    Uint8List message,
    Uint8List signature,
  ) {
    final n = parameters.n;
    final randomizer = Uint8List.sublistView(signature, 8, 8 + n);
    final digest = parameters.hash([
      identifier,
      leaf,
      _messageTag,
      randomizer,
      message,
    ]);

    // The message digest followed by its checksum, read w bits at a time.
    final checksum = parameters.checksum(digest);
    final coefficients = Uint8List(n + 2)
      ..setAll(0, digest)
      ..[n] = checksum >> 8
      ..[n + 1] = checksum & 0xff;

    // One buffer per hash input: I, q, the chain index, the step, the value.
    final input = Uint8List(23 + n)
      ..setAll(0, identifier)
      ..setAll(16, leaf);
    final lastStep = (1 << parameters.w) - 1;
    final ends = <Uint8List>[];
    for (var chain = 0; chain < parameters.p; chain++) {
      final start = 8 + n * (chain + 1);
      input
        ..[20] = chain >> 8
        ..[21] = chain & 0xff
        ..setRange(23, 23 + n, signature, start);
      for (
        var step = parameters.coefficient(coefficients, chain);
        step < lastStep;
        step++
      ) {
        input[22] = step;
        input.setAll(23, parameters.hash([input]));
      }
      ends.add(input.sublist(23));
    }
    return parameters.hash([identifier, leaf, _publicKeyTag, ...ends]);
  }
}

/// Domain separation tags of RFC 8554, section 7.1.
const List<int> _publicKeyTag = [0x80, 0x80];
const List<int> _messageTag = [0x81, 0x81];
const List<int> _leafTag = [0x82, 0x82];
const List<int> _interiorTag = [0x83, 0x83];

/// The hash functions LMS is defined over.
enum _HashFamily { sha256, shake256 }

/// Decodes the hash family of a type code whose first [perFamily] codes use
/// SHA-256 and whose next [perFamily] codes use SHAKE256.
_HashFamily _familyOf(int index, int perFamily) =>
    index < perFamily ? _HashFamily.sha256 : _HashFamily.shake256;

/// The parameters of an LMS tree (RFC 8554, section 5.1, and RFC 9858).
final class _TreeParameters {
  _TreeParameters._(this.typeCode, this.family, this.m, this.h);

  /// Returns the parameters for [typeCode], or `null` if it is unknown.
  ///
  /// Codes 0x05 to 0x18 are four blocks of five tree heights: SHA-256 with
  /// 32-byte and 24-byte nodes, then SHAKE256 with the same two sizes.
  static _TreeParameters? of(int typeCode) {
    if (typeCode < 0x05 || typeCode > 0x18) return null;
    final index = typeCode - 0x05;
    final block = index ~/ 5;
    return _TreeParameters._(
      typeCode,
      _familyOf(index, 10),
      block.isEven ? 32 : 24,
      5 * (index % 5 + 1),
    );
  }

  final int typeCode;
  final _HashFamily family;

  /// Length in bytes of a tree node.
  final int m;

  /// Height of the tree.
  final int h;

  int get leafCount => 1 << h;
}

/// The parameters of an LM-OTS one-time signature (RFC 8554, section 4.1,
/// and RFC 9858).
final class _OneTimeParameters {
  _OneTimeParameters._(
    this.typeCode,
    this.family,
    this.n,
    this.w,
    int digestCoefficients,
    int checksumCoefficients,
  ) : p = digestCoefficients + checksumCoefficients,
      _shift = 16 - checksumCoefficients * w;

  /// Returns the parameters for [typeCode], or `null` if it is unknown.
  ///
  /// Codes 0x01 to 0x10 are four blocks of four Winternitz widths: SHA-256
  /// with 32-byte and 24-byte values, then SHAKE256 with the same two sizes.
  static _OneTimeParameters? of(int typeCode) {
    if (typeCode < 0x01 || typeCode > 0x10) return null;
    final index = typeCode - 0x01;
    final n = (index >> 2).isEven ? 32 : 24;
    final w = 1 << (index & 3);
    final digestCoefficients = (8 * n) ~/ w;
    final checksumCoefficients = (_checksumBits(n, w) + w - 1) ~/ w;
    return _OneTimeParameters._(
      typeCode,
      _familyOf(index, 8),
      n,
      w,
      digestCoefficients,
      checksumCoefficients,
    );
  }

  /// Number of bits needed for the largest possible checksum, which is
  /// `(2^w - 1)` times the number of coefficients of the digest.
  static int _checksumBits(int n, int w) =>
      (((1 << w) - 1) * ((8 * n) ~/ w)).bitLength;

  final int typeCode;
  final _HashFamily family;

  /// Length in bytes of a hash value.
  final int n;

  /// Winternitz width: the number of bits one hash chain signs.
  final int w;

  /// Number of hash chains.
  final int p;

  /// Left shift that puts the checksum coefficients at the top of the
  /// 16-bit checksum field.
  final int _shift;

  /// Hashes the concatenation of [parts] to [n] bytes.
  Uint8List hash(List<List<int>> parts) => switch (family) {
    _HashFamily.sha256 => Sha256.hash(parts, n),
    _HashFamily.shake256 => shake256(parts, n),
  };

  /// The [index]-th group of [w] bits of [bytes] (RFC 8554, section 3.1.3).
  int coefficient(Uint8List bytes, int index) {
    final bitOffset = index * w;
    final shift = 8 - w - (bitOffset & 7);
    return (bytes[bitOffset >> 3] >> shift) & ((1 << w) - 1);
  }

  /// The checksum of a message [digest] (RFC 8554, algorithm 2).
  int checksum(Uint8List digest) {
    final count = (8 * n) ~/ w;
    final maximum = (1 << w) - 1;
    var sum = 0;
    for (var i = 0; i < count; i++) {
      sum += maximum - coefficient(digest, i);
    }
    return sum << _shift;
  }
}

/// A decoded LMS public key (RFC 8554, section 5.3).
final class _PublicKey {
  _PublicKey._(this.tree, this.oneTime, this.identifier, this.root);

  /// Decodes [publicKey] or throws [InvalidKeyException].
  factory _PublicKey.decode(Uint8List publicKey) {
    if (publicKey.length < 8) {
      throw const InvalidKeyException('The LMS public key is too short.');
    }
    final view = ByteData.sublistView(publicKey);
    final tree = _TreeParameters.of(view.getUint32(0));
    final oneTime = _OneTimeParameters.of(view.getUint32(4));
    if (tree == null || oneTime == null) {
      throw const InvalidKeyException(
        'The LMS public key has an unknown type code.',
      );
    }
    // SP 800-208, section 4: both parts use the same hash and output size.
    if (tree.family != oneTime.family || tree.m != oneTime.n) {
      throw const InvalidKeyException(
        'The LMS public key mixes two hash functions.',
      );
    }
    final length = 24 + tree.m;
    if (publicKey.length != length) {
      throw InvalidKeyException(
        'An LMS public key of this type is $length bytes long, '
        'got ${publicKey.length} bytes.',
      );
    }
    return _PublicKey._(
      tree,
      oneTime,
      Uint8List.sublistView(publicKey, 8, 24),
      Uint8List.sublistView(publicKey, 24),
    );
  }

  final _TreeParameters tree;
  final _OneTimeParameters oneTime;

  /// The 16-byte identifier `I` of the key pair.
  final Uint8List identifier;

  /// The root `T[1]` of the tree.
  final Uint8List root;
}
