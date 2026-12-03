import 'dart:typed_data';

import 'errors.dart';
import 'internal/bytes.dart';
import 'internal/der.dart';
import 'internal/pem.dart';
import 'ml_dsa_87.dart';
import 'ml_kem_1024.dart';
import 'mlkem/ml_kem_internal.dart';

const String _publicKeyLabel = 'PUBLIC KEY';
const String _privateKeyLabel = 'PRIVATE KEY';

/// Standard encodings of ML-KEM-1024 keys (RFC 9935).
///
/// The rest of this package handles keys as the raw bytes that FIPS 203
/// defines. Certificates, key stores and other tools exchange keys wrapped
/// in ASN.1 structures instead. This class converts between the two:
///
/// * A public key is a `SubjectPublicKeyInfo`, the content of a
///   `PUBLIC KEY` PEM file.
/// * A private key is a PKCS #8 `PrivateKeyInfo`, the content of a
///   `PRIVATE KEY` PEM file.
///
/// ```dart
/// final keyPair = MlKem1024.generateKeyPair();
/// final pem = MlKem1024KeyCodec.privateKeyToPem(keyPair);
///
/// final restored = MlKem1024KeyCodec.privateKeyFromPem(pem);
/// ```
///
/// Files written by OpenSSL 3.5 or later can be read, and the files written
/// here can be read by it.
///
/// A PEM file of a private key is not encrypted. Protect it like the key
/// itself.
abstract final class MlKem1024KeyCodec {
  /// `id-alg-ml-kem-1024`, 2.16.840.1.101.3.4.4.3.
  static const _algorithm = _Algorithm(
    name: 'ML-KEM-1024',
    objectIdentifier: [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03],
    seedLength: MlKem1024.seedLength,
    expandedKeyLength: MlKem1024.decapsulationKeyLength,
  );

  /// Encodes [encapsulationKey] as a DER `SubjectPublicKeyInfo`.
  ///
  /// Throws [InvalidKeyException] if the key is not a valid ML-KEM-1024
  /// encapsulation key.
  static Uint8List publicKeyToDer(Uint8List encapsulationKey) =>
      _algorithm.encodePublicKey(_checkedPublicKey(encapsulationKey));

  /// Encodes [encapsulationKey] as a `PUBLIC KEY` PEM block.
  ///
  /// Throws [InvalidKeyException] if the key is not a valid ML-KEM-1024
  /// encapsulation key.
  static String publicKeyToPem(Uint8List encapsulationKey) =>
      pemEncode(_publicKeyLabel, publicKeyToDer(encapsulationKey));

  /// Decodes a DER `SubjectPublicKeyInfo` and returns the raw encapsulation
  /// key.
  ///
  /// Throws [InvalidKeyException] if the encoding is malformed, names another
  /// algorithm, or holds an invalid key.
  static Uint8List publicKeyFromDer(Uint8List der) =>
      _checkedPublicKey(_algorithm.decodePublicKey(der));

  /// Decodes a `PUBLIC KEY` PEM block and returns the raw encapsulation key.
  ///
  /// Throws [InvalidKeyException] under the conditions of
  /// [publicKeyFromDer], or if the text is not a single PEM block of that
  /// type.
  static Uint8List publicKeyFromPem(String pem) =>
      publicKeyFromDer(_algorithm.decodePem(_publicKeyLabel, pem));

  /// Encodes the private key of [keyPair] as a DER PKCS #8 `PrivateKeyInfo`.
  ///
  /// The 64-byte seed is written when the pair has one. That is the format
  /// RFC 9935 recommends. A pair without a seed is written in the expanded
  /// format.
  static Uint8List privateKeyToDer(MlKem1024KeyPair keyPair) =>
      _algorithm.encodePrivateKey(
        seed: keyPair.seed,
        expandedKey: keyPair.decapsulationKey,
      );

  /// Encodes the private key of [keyPair] as a `PRIVATE KEY` PEM block.
  ///
  /// See [privateKeyToDer] for the format. The text is not encrypted.
  static String privateKeyToPem(MlKem1024KeyPair keyPair) =>
      pemEncode(_privateKeyLabel, privateKeyToDer(keyPair));

  /// Decodes a DER PKCS #8 `PrivateKeyInfo` into a key pair.
  ///
  /// All three formats of RFC 9935 are accepted: the seed, the expanded key,
  /// or both. When both are present they must describe the same key.
  ///
  /// Throws [InvalidKeyException] if the encoding is malformed, names another
  /// algorithm, or holds an invalid or inconsistent key.
  static MlKem1024KeyPair privateKeyFromDer(Uint8List der) {
    final (seed, expandedKey) = _algorithm.decodePrivateKey(der);
    if (seed == null) {
      return MlKem1024.keyPairFromDecapsulationKey(expandedKey!);
    }
    final keyPair = MlKem1024.keyPairFromSeed(seed);
    _algorithm.checkConsistency(keyPair.decapsulationKey, expandedKey);
    return keyPair;
  }

  /// Decodes a `PRIVATE KEY` PEM block into a key pair.
  ///
  /// Throws [InvalidKeyException] under the conditions of
  /// [privateKeyFromDer], or if the text is not a single PEM block of that
  /// type.
  static MlKem1024KeyPair privateKeyFromPem(String pem) =>
      privateKeyFromDer(_algorithm.decodePem(_privateKeyLabel, pem));

  static Uint8List _checkedPublicKey(Uint8List encapsulationKey) {
    if (!MlKemInternal.isValidEncapsulationKey(encapsulationKey)) {
      throw const InvalidKeyException(
        'Not a valid ML-KEM-1024 encapsulation key.',
      );
    }
    return encapsulationKey;
  }
}

/// Standard encodings of ML-DSA-87 keys (RFC 9881).
///
/// The rest of this package handles keys as the raw bytes that FIPS 204
/// defines. Certificates, key stores and other tools exchange keys wrapped
/// in ASN.1 structures instead. This class converts between the two:
///
/// * A public key is a `SubjectPublicKeyInfo`, the content of a
///   `PUBLIC KEY` PEM file.
/// * A private key is a PKCS #8 `PrivateKeyInfo`, the content of a
///   `PRIVATE KEY` PEM file.
///
/// ```dart
/// final keyPair = MlDsa87.generateKeyPair();
/// final pem = MlDsa87KeyCodec.publicKeyToPem(keyPair.publicKey);
///
/// final publicKey = MlDsa87KeyCodec.publicKeyFromPem(pem);
/// ```
///
/// Files written by OpenSSL 3.5 or later can be read, and the files written
/// here can be read by it.
///
/// A PEM file of a private key is not encrypted. Protect it like the key
/// itself.
abstract final class MlDsa87KeyCodec {
  /// `id-ml-dsa-87`, 2.16.840.1.101.3.4.3.19.
  static const _algorithm = _Algorithm(
    name: 'ML-DSA-87',
    objectIdentifier: [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
    seedLength: MlDsa87.seedLength,
    expandedKeyLength: MlDsa87.privateKeyLength,
  );

  /// Encodes [publicKey] as a DER `SubjectPublicKeyInfo`.
  ///
  /// Throws [InvalidKeyException] if the key has the wrong length.
  static Uint8List publicKeyToDer(Uint8List publicKey) =>
      _algorithm.encodePublicKey(_checkedPublicKey(publicKey));

  /// Encodes [publicKey] as a `PUBLIC KEY` PEM block.
  ///
  /// Throws [InvalidKeyException] if the key has the wrong length.
  static String publicKeyToPem(Uint8List publicKey) =>
      pemEncode(_publicKeyLabel, publicKeyToDer(publicKey));

  /// Decodes a DER `SubjectPublicKeyInfo` and returns the raw public key.
  ///
  /// Throws [InvalidKeyException] if the encoding is malformed, names another
  /// algorithm, or holds a key of the wrong length.
  static Uint8List publicKeyFromDer(Uint8List der) =>
      _checkedPublicKey(_algorithm.decodePublicKey(der));

  /// Decodes a `PUBLIC KEY` PEM block and returns the raw public key.
  ///
  /// Throws [InvalidKeyException] under the conditions of
  /// [publicKeyFromDer], or if the text is not a single PEM block of that
  /// type.
  static Uint8List publicKeyFromPem(String pem) =>
      publicKeyFromDer(_algorithm.decodePem(_publicKeyLabel, pem));

  /// Encodes the private key of [keyPair] as a DER PKCS #8 `PrivateKeyInfo`.
  ///
  /// The 32-byte seed is written when the pair has one. That is the format
  /// RFC 9881 recommends. A pair without a seed is written in the expanded
  /// format.
  static Uint8List privateKeyToDer(MlDsa87KeyPair keyPair) => _algorithm
      .encodePrivateKey(seed: keyPair.seed, expandedKey: keyPair.privateKey);

  /// Encodes the private key of [keyPair] as a `PRIVATE KEY` PEM block.
  ///
  /// See [privateKeyToDer] for the format. The text is not encrypted.
  static String privateKeyToPem(MlDsa87KeyPair keyPair) =>
      pemEncode(_privateKeyLabel, privateKeyToDer(keyPair));

  /// Decodes a DER PKCS #8 `PrivateKeyInfo` into a key pair.
  ///
  /// All three formats of RFC 9881 are accepted: the seed, the expanded key,
  /// or both. When both are present they must describe the same key.
  ///
  /// Throws [InvalidKeyException] if the encoding is malformed, names another
  /// algorithm, or holds an invalid or inconsistent key.
  static MlDsa87KeyPair privateKeyFromDer(Uint8List der) {
    final (seed, expandedKey) = _algorithm.decodePrivateKey(der);
    if (seed == null) return MlDsa87.keyPairFromPrivateKey(expandedKey!);
    final keyPair = MlDsa87.keyPairFromSeed(seed);
    _algorithm.checkConsistency(keyPair.privateKey, expandedKey);
    return keyPair;
  }

  /// Decodes a `PRIVATE KEY` PEM block into a key pair.
  ///
  /// Throws [InvalidKeyException] under the conditions of
  /// [privateKeyFromDer], or if the text is not a single PEM block of that
  /// type.
  static MlDsa87KeyPair privateKeyFromPem(String pem) =>
      privateKeyFromDer(_algorithm.decodePem(_privateKeyLabel, pem));

  static Uint8List _checkedPublicKey(Uint8List publicKey) {
    if (publicKey.length != MlDsa87.publicKeyLength) {
      throw InvalidKeyException(
        'An ML-DSA-87 public key is ${MlDsa87.publicKeyLength} bytes long, '
        'got ${publicKey.length} bytes.',
      );
    }
    return publicKey;
  }
}

/// The ASN.1 layout that ML-KEM and ML-DSA keys share.
///
/// ```text
/// SubjectPublicKeyInfo ::= SEQUENCE {
///   algorithm  SEQUENCE { OBJECT IDENTIFIER },  -- no parameters
///   publicKey  BIT STRING }
///
/// PrivateKeyInfo ::= SEQUENCE {
///   version    INTEGER (0),
///   algorithm  SEQUENCE { OBJECT IDENTIFIER },
///   privateKey OCTET STRING }                   -- holds the CHOICE below
///
/// PrivateKey ::= CHOICE {
///   seed        [0] OCTET STRING,
///   expandedKey OCTET STRING,
///   both        SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING } }
/// ```
final class _Algorithm {
  const _Algorithm({
    required this.name,
    required this.objectIdentifier,
    required this.seedLength,
    required this.expandedKeyLength,
  });

  final String name;
  final List<int> objectIdentifier;
  final int seedLength;
  final int expandedKeyLength;

  Uint8List get _identifier => derEncode(derSequence, [
    derEncode(derObjectIdentifier, [objectIdentifier]),
  ]);

  Uint8List encodePublicKey(Uint8List key) => derEncode(derSequence, [
    _identifier,
    // The leading zero says that no bits of the last byte are unused.
    derEncode(derBitString, [
      const [0],
      key,
    ]),
  ]);

  Uint8List decodePublicKey(Uint8List der) => _decode('public key', () {
    final outer = DerReader(der);
    final body = DerReader(outer.read(derSequence, 'The key'));
    outer.expectEnd('the key');
    _readIdentifier(body);
    final bits = body.read(derBitString, 'The public key');
    body.expectEnd('the public key');
    if (bits.isEmpty || bits[0] != 0) {
      throw const FormatException(
        'The public key is not a whole number of bytes',
      );
    }
    return Uint8List.sublistView(bits, 1);
  });

  Uint8List encodePrivateKey({
    required Uint8List? seed,
    required Uint8List expandedKey,
  }) => derEncode(derSequence, [
    derEncode(derInteger, [
      const [0],
    ]),
    _identifier,
    derEncode(derOctetString, [
      seed != null
          ? derEncode(derContextZero, [seed])
          : derEncode(derOctetString, [expandedKey]),
    ]),
  ]);

  /// Returns the seed, the expanded key, or both.
  (Uint8List?, Uint8List?) decodePrivateKey(Uint8List der) =>
      _decode('private key', () {
        final outer = DerReader(der);
        final body = DerReader(outer.read(derSequence, 'The key'));
        outer.expectEnd('the key');
        final version = body.read(derInteger, 'The version');
        if (version.length != 1 || version[0] != 0) {
          throw const FormatException('Only version 0 is supported');
        }
        _readIdentifier(body);
        final choice = DerReader(body.read(derOctetString, 'The private key'));
        body.expectEnd('the private key');

        Uint8List? seed;
        Uint8List? expandedKey;
        switch (choice.nextTag) {
          case derContextZero:
            seed = choice.read(derContextZero, 'The seed');
          case derOctetString:
            expandedKey = choice.read(derOctetString, 'The expanded key');
          default:
            final both = DerReader(choice.read(derSequence, 'The private key'));
            seed = both.read(derOctetString, 'The seed');
            expandedKey = both.read(derOctetString, 'The expanded key');
            both.expectEnd('the expanded key');
        }
        choice.expectEnd('the private key');

        if (seed != null && seed.length != seedLength) {
          throw const FormatException('The seed has the wrong length');
        }
        if (expandedKey != null && expandedKey.length != expandedKeyLength) {
          throw const FormatException('The expanded key has the wrong length');
        }
        return (seed, expandedKey);
      });

  Uint8List decodePem(String label, String pem) =>
      _decode('PEM text', () => pemDecode(label, pem));

  /// Fails unless the expanded key that came with a seed is the key the seed
  /// determines.
  void checkConsistency(Uint8List derived, Uint8List? stored) {
    if (stored != null && !constantTimeEquals(derived, stored)) {
      throw InvalidKeyException(
        'The seed and the expanded key of the $name private key do not '
        'describe the same key.',
      );
    }
  }

  void _readIdentifier(DerReader body) {
    final identifier = DerReader(body.read(derSequence, 'The algorithm'));
    final found = identifier.read(derObjectIdentifier, 'The algorithm');
    if (found.length != objectIdentifier.length ||
        !constantTimeEquals(found, objectIdentifier)) {
      throw FormatException('The key is not an $name key');
    }
    // RFC 9935 and RFC 9881: the parameters must be absent.
    identifier.expectEnd('the algorithm');
  }

  /// Runs [read] and reports any structural problem as an
  /// [InvalidKeyException].
  T _decode<T>(String what, T Function() read) {
    try {
      return read();
    } on FormatException catch (error) {
      throw InvalidKeyException('Malformed $name $what: ${error.message}.');
    }
  }
}
