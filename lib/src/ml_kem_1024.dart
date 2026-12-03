import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'mlkem/ml_kem_internal.dart';
import 'mlkem/params.dart';

/// ML-KEM-1024, the module-lattice key-encapsulation mechanism of FIPS 203.
///
/// A KEM lets two parties agree on a shared secret over a channel that an
/// attacker can read. It is the CNSA 2.0 replacement for Diffie-Hellman and
/// RSA key transport, and it is designed to resist attacks by quantum
/// computers.
///
/// The exchange has three steps:
///
/// ```dart
/// // 1. The receiver creates a key pair and publishes the encapsulation key.
/// final receiver = MlKem1024.generateKeyPair();
///
/// // 2. The sender encapsulates to that key. It keeps the shared secret and
/// //    sends the ciphertext.
/// final sent = MlKem1024.encapsulate(receiver.encapsulationKey);
///
/// // 3. The receiver decapsulates the ciphertext and gets the same secret.
/// final sharedSecret = MlKem1024.decapsulate(
///   receiver.decapsulationKey,
///   sent.ciphertext,
/// );
/// ```
///
/// The 32-byte shared secret can be used directly as an [Aes256Gcm] key.
///
/// ML-KEM does not authenticate anyone. Sign the encapsulation key or the
/// transcript with [MlDsa87] if you need to know who you are talking to.
abstract final class MlKem1024 {
  /// Length in bytes of a key generation seed.
  static const int seedLength = 64;

  /// Length in bytes of an encapsulation (public) key.
  static const int encapsulationKeyLength = kemEncapsulationKeyLength;

  /// Length in bytes of a decapsulation (private) key.
  static const int decapsulationKeyLength = kemDecapsulationKeyLength;

  /// Length in bytes of a ciphertext.
  static const int ciphertextLength = kemCiphertextLength;

  /// Length in bytes of the shared secret.
  static const int sharedSecretLength = kemSymmetricLength;

  /// Generates a fresh key pair from the platform's secure random number
  /// generator (FIPS 203, algorithm 19).
  static MlKem1024KeyPair generateKeyPair() =>
      keyPairFromSeed(secureRandomBytes(seedLength));

  /// Rebuilds the key pair that a 64-byte [seed] determines.
  ///
  /// The seed is the concatenation `d || z` of FIPS 203. Storing the seed
  /// instead of the 3168-byte decapsulation key is a compact way to keep a
  /// private key. The seed is as sensitive as the private key itself and must
  /// come from a cryptographically secure random number generator.
  ///
  /// Throws [ArgumentError] if the seed is not exactly 64 bytes long.
  static MlKem1024KeyPair keyPairFromSeed(Uint8List seed) {
    if (seed.length != seedLength) {
      throw ArgumentError.value(
        seed.length,
        'seed.length',
        'The seed must be exactly $seedLength bytes long',
      );
    }
    final (encapsulationKey, decapsulationKey) = MlKemInternal.generateKeyPair(
      Uint8List.sublistView(seed, 0, 32),
      Uint8List.sublistView(seed, 32),
    );
    return MlKem1024KeyPair._(
      encapsulationKey,
      decapsulationKey,
      Uint8List.fromList(seed),
    );
  }

  /// Rebuilds a key pair from a 3168-byte [decapsulationKey] alone.
  ///
  /// The decapsulation key of FIPS 203 embeds its encapsulation key, so the
  /// pair can be recovered without the seed. Use this for keys that were
  /// stored or received in expanded form. The result has no
  /// [MlKem1024KeyPair.seed].
  ///
  /// The key is checked before it is accepted: the length, the hash stored
  /// inside it, the embedded encapsulation key, and that a secret
  /// encapsulated to that key decapsulates to the same value.
  ///
  /// Throws [InvalidKeyException] if any check fails.
  static MlKem1024KeyPair keyPairFromDecapsulationKey(
    Uint8List decapsulationKey,
  ) {
    if (!MlKemInternal.isValidDecapsulationKey(decapsulationKey)) {
      throw const InvalidKeyException(
        'Not a valid ML-KEM-1024 decapsulation key.',
      );
    }
    final key = Uint8List.fromList(decapsulationKey);
    final encapsulationKey = key.sublist(
      kemPkeDecryptionKeyLength,
      kemPkeDecryptionKeyLength + kemEncapsulationKeyLength,
    );
    if (!MlKemInternal.isValidEncapsulationKey(encapsulationKey)) {
      throw const InvalidKeyException(
        'The ML-KEM-1024 decapsulation key embeds an invalid encapsulation '
        'key.',
      );
    }
    final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
      encapsulationKey,
      secureRandomBytes(kemSymmetricLength),
    );
    final recovered = MlKemInternal.decapsulate(key, ciphertext);
    if (!constantTimeEquals(recovered, sharedSecret)) {
      throw const InvalidKeyException(
        'The two halves of the ML-KEM-1024 decapsulation key do not belong '
        'together.',
      );
    }
    return MlKem1024KeyPair._(encapsulationKey, key, null);
  }

  /// Creates a shared secret and the ciphertext that carries it to the owner
  /// of [encapsulationKey] (FIPS 203, algorithm 20).
  ///
  /// The key is validated first, as the standard requires for keys that come
  /// from another party.
  ///
  /// Throws [InvalidKeyException] if the key has the wrong length or is not a
  /// valid ML-KEM-1024 encapsulation key.
  static MlKem1024Encapsulation encapsulate(Uint8List encapsulationKey) {
    if (!MlKemInternal.isValidEncapsulationKey(encapsulationKey)) {
      throw const InvalidKeyException(
        'Not a valid ML-KEM-1024 encapsulation key.',
      );
    }
    final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
      encapsulationKey,
      secureRandomBytes(kemSymmetricLength),
    );
    return MlKem1024Encapsulation._(ciphertext, sharedSecret);
  }

  /// Recovers the shared secret from [ciphertext] with [decapsulationKey]
  /// (FIPS 203, algorithm 21).
  ///
  /// A ciphertext that was tampered with does not cause an error. It yields a
  /// different, unpredictable secret, so the two sides simply fail to
  /// communicate. This behaviour is required by the standard and protects the
  /// private key. Confirm the key, for example by decrypting an [Aes256Gcm]
  /// message with it, before trusting the session.
  ///
  /// Throws [InvalidKeyException] if the decapsulation key has the wrong
  /// length or is corrupted.
  ///
  /// Throws [InvalidCiphertextException] if the ciphertext has the wrong
  /// length.
  static Uint8List decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) {
    if (!MlKemInternal.isValidDecapsulationKey(decapsulationKey)) {
      throw const InvalidKeyException(
        'Not a valid ML-KEM-1024 decapsulation key.',
      );
    }
    if (ciphertext.length != ciphertextLength) {
      throw InvalidCiphertextException(
        'An ML-KEM-1024 ciphertext is $ciphertextLength bytes long, '
        'got ${ciphertext.length} bytes.',
      );
    }
    return MlKemInternal.decapsulate(decapsulationKey, ciphertext);
  }
}

/// An ML-KEM-1024 key pair.
final class MlKem1024KeyPair {
  MlKem1024KeyPair._(this.encapsulationKey, this.decapsulationKey, this.seed);

  /// The public key, 1568 bytes. Safe to publish.
  final Uint8List encapsulationKey;

  /// The private key, 3168 bytes. Keep it secret.
  final Uint8List decapsulationKey;

  /// The 64-byte seed the pair was derived from, or `null` when the pair was
  /// rebuilt from a decapsulation key alone.
  ///
  /// The seed is the most compact form of the private key and the form the
  /// standards recommend for storage. Keep it secret.
  final Uint8List? seed;
}

/// The result of [MlKem1024.encapsulate].
final class MlKem1024Encapsulation {
  MlKem1024Encapsulation._(this.ciphertext, this.sharedSecret);

  /// The 1568-byte value to send to the owner of the encapsulation key.
  final Uint8List ciphertext;

  /// The 32-byte secret shared with the owner of the encapsulation key. Keep
  /// it secret.
  final Uint8List sharedSecret;
}
