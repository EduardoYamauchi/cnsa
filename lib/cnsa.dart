/// The CNSA 2.0 algorithm suite in pure Dart.
///
/// CNSA 2.0 is the set of algorithms the NSA requires for US national
/// security systems. This library implements the general purpose part of it
/// and nothing else, each algorithm at the single strength the suite
/// approves:
///
/// * [MlKem1024] for key establishment (FIPS 203).
/// * [MlDsa87] for digital signatures (FIPS 204).
/// * [Aes256Gcm] for authenticated encryption (FIPS 197, SP 800-38D).
/// * [Sha384] and [Sha512] for hashing (FIPS 180-4).
/// * [HmacSha384], [HmacSha512], [HkdfSha384] and [HkdfSha512], built on
///   those hashes, for message authentication and key derivation
///   (RFC 2104, RFC 5869).
/// * [Lms] for verifying software and firmware signatures (SP 800-208).
///
/// All byte inputs and outputs are `Uint8List`. Keys are the raw bytes the
/// standards define. [MlKem1024KeyCodec] and [MlDsa87KeyCodec] convert them
/// to and from the PEM and DER files that other tools exchange.
///
/// The package also ships a command, `dart run cnsa:audit`, that reports
/// algorithms outside the suite in the source of a project.
///
/// [CnsaSelfTest] runs known answers for every algorithm on the device the
/// application runs on.
///
/// Data that fails a cryptographic check raises a [CnsaException]. Misuse of
/// the API, such as a nonce of the wrong length, raises an [ArgumentError].
///
/// This library has not been audited and is not FIPS 140-3 validated. Read
/// the limitations in the README before relying on it.
library;

export 'src/aes256_gcm.dart';
export 'src/errors.dart';
export 'src/hkdf.dart';
export 'src/hmac.dart';
export 'src/key_codec.dart';
export 'src/lms.dart';
export 'src/ml_dsa_87.dart';
export 'src/ml_kem_1024.dart';
export 'src/self_test.dart';
export 'src/sha2.dart';
