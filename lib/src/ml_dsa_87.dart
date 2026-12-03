import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'mldsa/codec.dart';
import 'mldsa/ml_dsa_internal.dart';
import 'mldsa/params.dart';

/// ML-DSA-87, the module-lattice digital signature algorithm of FIPS 204.
///
/// A signature proves that the holder of a private key approved a message
/// and that the message has not changed since. ML-DSA is the CNSA 2.0
/// replacement for RSA and ECDSA signatures, and it is designed to resist
/// attacks by quantum computers.
///
/// ```dart
/// final keyPair = MlDsa87.generateKeyPair();
///
/// final signature = MlDsa87.sign(keyPair.privateKey, message);
///
/// final isValid = MlDsa87.verify(keyPair.publicKey, message, signature);
/// ```
///
/// This is the pure variant of ML-DSA, which signs the message itself. The
/// pre-hash variant HashML-DSA is intentionally not provided.
abstract final class MlDsa87 {
  /// Length in bytes of a key generation seed.
  static const int seedLength = dsaSeedLength;

  /// Length in bytes of a public key.
  static const int publicKeyLength = dsaPublicKeyLength;

  /// Length in bytes of a private key.
  static const int privateKeyLength = dsaPrivateKeyLength;

  /// Length in bytes of a signature.
  static const int signatureLength = dsaSignatureLength;

  /// Maximum length in bytes of the optional context string.
  static const int maxContextLength = 255;

  /// Generates a fresh key pair from the platform's secure random number
  /// generator (FIPS 204, algorithm 1).
  static MlDsa87KeyPair generateKeyPair() =>
      keyPairFromSeed(secureRandomBytes(seedLength));

  /// Rebuilds the key pair that a 32-byte [seed] determines.
  ///
  /// Storing the seed instead of the 4896-byte private key is a compact way
  /// to keep a signing key. The seed is as sensitive as the private key
  /// itself and must come from a cryptographically secure random number
  /// generator.
  ///
  /// Throws [ArgumentError] if the seed is not exactly 32 bytes long.
  static MlDsa87KeyPair keyPairFromSeed(Uint8List seed) {
    if (seed.length != seedLength) {
      throw ArgumentError.value(
        seed.length,
        'seed.length',
        'The seed must be exactly $seedLength bytes long',
      );
    }
    final (publicKey, privateKey) = MlDsaInternal.generateKeyPair(seed);
    return MlDsa87KeyPair._(publicKey, privateKey, Uint8List.fromList(seed));
  }

  /// Rebuilds a key pair from a 4896-byte [privateKey] alone.
  ///
  /// The public key is recomputed from the secret vectors inside the private
  /// key. Use this for keys that were stored or received in expanded form.
  /// The result has no [MlDsa87KeyPair.seed].
  ///
  /// The key is checked before it is accepted: the length, the range of the
  /// secret vectors, and that the other fields of the key agree with the
  /// public key those vectors determine.
  ///
  /// Throws [InvalidKeyException] if any check fails.
  static MlDsa87KeyPair keyPairFromPrivateKey(Uint8List privateKey) {
    if (privateKey.length != privateKeyLength) {
      throw InvalidKeyException(
        'An ML-DSA-87 private key is $privateKeyLength bytes long, '
        'got ${privateKey.length} bytes.',
      );
    }
    final copy = Uint8List.fromList(privateKey);
    final key = DsaPrivateKey.tryDecode(copy);
    if (key == null) {
      throw const InvalidKeyException('Malformed ML-DSA-87 private key.');
    }
    final publicKey = MlDsaInternal.publicKeyOf(key);
    if (publicKey == null) {
      throw const InvalidKeyException(
        'The parts of the ML-DSA-87 private key do not belong together.',
      );
    }
    return MlDsa87KeyPair._(publicKey, copy, null);
  }

  /// Signs [message] with [privateKey] and returns the 4627-byte signature
  /// (FIPS 204, algorithm 2).
  ///
  /// The optional [context] is a domain separation label of at most 255
  /// bytes. A signature only verifies under the same context, which stops a
  /// signature made for one purpose from being accepted for another. Both
  /// sides must agree on it in advance.
  ///
  /// By default signing is hedged: it mixes fresh randomness into every
  /// signature, so signing the same message twice gives different signatures
  /// that both verify. This is the mode FIPS 204 recommends because it limits
  /// the damage of fault and side-channel attacks. Set [deterministic] to
  /// `true` only if you need the same input to always produce the same
  /// signature.
  ///
  /// Throws [InvalidKeyException] if the private key has the wrong length or
  /// is malformed.
  ///
  /// Throws [ArgumentError] if the context is longer than 255 bytes.
  static Uint8List sign(
    Uint8List privateKey,
    Uint8List message, {
    Uint8List? context,
    bool deterministic = false,
  }) {
    final prefix = _messagePrefix(context);
    if (privateKey.length != privateKeyLength) {
      throw InvalidKeyException(
        'An ML-DSA-87 private key is $privateKeyLength bytes long, '
        'got ${privateKey.length} bytes.',
      );
    }
    final key = DsaPrivateKey.tryDecode(privateKey);
    if (key == null) {
      throw const InvalidKeyException('Malformed ML-DSA-87 private key.');
    }
    final mu = MlDsaInternal.messageRepresentative(key.publicKeyHash, [
      prefix,
      message,
    ]);
    final randomizer = deterministic
        ? Uint8List(dsaSeedLength)
        : secureRandomBytes(dsaSeedLength);
    return MlDsaInternal.sign(key, mu, randomizer);
  }

  /// Returns whether [signature] is a valid signature of [message] under
  /// [publicKey] (FIPS 204, algorithm 3).
  ///
  /// Pass the same [context] that was used for signing, if any.
  ///
  /// A malformed signature, including one of the wrong length, is reported
  /// as `false` and never as an exception.
  ///
  /// Throws [InvalidKeyException] if the public key has the wrong length.
  ///
  /// Throws [ArgumentError] if the context is longer than 255 bytes.
  static bool verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature, {
    Uint8List? context,
  }) {
    final prefix = _messagePrefix(context);
    if (publicKey.length != publicKeyLength) {
      throw InvalidKeyException(
        'An ML-DSA-87 public key is $publicKeyLength bytes long, '
        'got ${publicKey.length} bytes.',
      );
    }
    final mu = MlDsaInternal.messageRepresentative(
      MlDsaInternal.publicKeyHash(publicKey),
      [prefix, message],
    );
    return MlDsaInternal.verify(publicKey, mu, signature);
  }

  /// Builds the header that pure ML-DSA puts in front of the message: a zero
  /// byte, the context length and the context itself.
  static Uint8List _messagePrefix(Uint8List? context) {
    final contextLength = context?.length ?? 0;
    if (contextLength > maxContextLength) {
      throw ArgumentError.value(
        contextLength,
        'context.length',
        'The context must be at most $maxContextLength bytes long',
      );
    }
    final prefix = Uint8List(2 + contextLength)..[1] = contextLength;
    if (context != null) prefix.setAll(2, context);
    return prefix;
  }
}

/// An ML-DSA-87 key pair.
final class MlDsa87KeyPair {
  MlDsa87KeyPair._(this.publicKey, this.privateKey, this.seed);

  /// The verification key, 2592 bytes. Safe to publish.
  final Uint8List publicKey;

  /// The signing key, 4896 bytes. Keep it secret.
  final Uint8List privateKey;

  /// The 32-byte seed the pair was derived from, or `null` when the pair was
  /// rebuilt from a private key alone.
  ///
  /// The seed is the most compact form of the private key and the form the
  /// standards recommend for storage. Keep it secret.
  final Uint8List? seed;
}
