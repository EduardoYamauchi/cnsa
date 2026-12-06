import 'dart:typed_data';

import 'internal/hkdf.dart';
import 'internal/hmac.dart';
import 'sha2.dart';

/// HKDF with SHA-384 (RFC 5869, NIST SP 800-56C).
///
/// Turns a shared secret into keys. The usual case is the 32-byte shared
/// secret of ML-KEM-1024, from which an application derives one or more
/// AES-256-GCM keys, each bound to its purpose through [derive]'s `info`.
///
/// ```dart
/// final sent = MlKem1024.encapsulate(encapsulationKey);
/// final key = HkdfSha384.derive(
///   sent.sharedSecret,
///   Aes256Gcm.keyLength,
///   info: utf8.encode('my-app v1 message key'),
/// );
/// ```
///
/// [extract] and [expand] are the two steps of RFC 5869 for protocols that
/// specify them separately.
abstract final class HkdfSha384 {
  /// Length of a pseudorandom key from [extract], in bytes.
  static const int pseudoRandomKeyLength = Sha384.length;

  /// The most output [expand] and [derive] give: 255 blocks of 48 bytes.
  static const int maxLength = 255 * Sha384.length;

  /// HKDF-Extract (RFC 5869, section 2.2).
  ///
  /// Without a [salt] the RFC uses a string of 48 zero bytes, which gives
  /// the same result as an empty one.
  static Uint8List extract(List<int> inputKeyMaterial, {List<int>? salt}) =>
      hmac(Sha384.new, salt ?? const <int>[], inputKeyMaterial);

  /// HKDF-Expand (RFC 5869, section 2.3): [length] bytes from
  /// [pseudoRandomKey], bound to [info].
  ///
  /// Throws [ArgumentError] if [pseudoRandomKey] is shorter than
  /// [pseudoRandomKeyLength], as RFC 5869 requires, or if [length] is
  /// negative or above [maxLength].
  static Uint8List expand(
    List<int> pseudoRandomKey,
    int length, {
    List<int> info = const <int>[],
  }) => hkdfExpand(Sha384.new, pseudoRandomKey, length, info);

  /// HKDF-Extract followed by HKDF-Expand: [length] bytes derived from
  /// [inputKeyMaterial], with an optional [salt], bound to [info].
  ///
  /// Throws [ArgumentError] if [length] is negative or above [maxLength].
  static Uint8List derive(
    List<int> inputKeyMaterial,
    int length, {
    List<int>? salt,
    List<int> info = const <int>[],
  }) => expand(extract(inputKeyMaterial, salt: salt), length, info: info);
}

/// HKDF with SHA-512 (RFC 5869, NIST SP 800-56C).
///
/// The same as [HkdfSha384] with SHA-512, the other hash function of
/// CNSA 2.0: 64-byte pseudorandom keys and up to 255 blocks of 64 bytes.
abstract final class HkdfSha512 {
  /// Length of a pseudorandom key from [extract], in bytes.
  static const int pseudoRandomKeyLength = Sha512.length;

  /// The most output [expand] and [derive] give: 255 blocks of 64 bytes.
  static const int maxLength = 255 * Sha512.length;

  /// HKDF-Extract (RFC 5869, section 2.2).
  ///
  /// Without a [salt] the RFC uses a string of 64 zero bytes, which gives
  /// the same result as an empty one.
  static Uint8List extract(List<int> inputKeyMaterial, {List<int>? salt}) =>
      hmac(Sha512.new, salt ?? const <int>[], inputKeyMaterial);

  /// HKDF-Expand (RFC 5869, section 2.3): [length] bytes from
  /// [pseudoRandomKey], bound to [info].
  ///
  /// Throws [ArgumentError] if [pseudoRandomKey] is shorter than
  /// [pseudoRandomKeyLength], as RFC 5869 requires, or if [length] is
  /// negative or above [maxLength].
  static Uint8List expand(
    List<int> pseudoRandomKey,
    int length, {
    List<int> info = const <int>[],
  }) => hkdfExpand(Sha512.new, pseudoRandomKey, length, info);

  /// HKDF-Extract followed by HKDF-Expand: [length] bytes derived from
  /// [inputKeyMaterial], with an optional [salt], bound to [info].
  ///
  /// Throws [ArgumentError] if [length] is negative or above [maxLength].
  static Uint8List derive(
    List<int> inputKeyMaterial,
    int length, {
    List<int>? salt,
    List<int> info = const <int>[],
  }) => expand(extract(inputKeyMaterial, salt: salt), length, info: info);
}
