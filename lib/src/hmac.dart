import 'dart:typed_data';

import 'internal/bytes.dart';
import 'internal/hmac.dart';
import 'sha2.dart';

/// HMAC with SHA-384 (RFC 2104, FIPS 198-1).
///
/// A message authentication code: whoever holds the key can compute and
/// check the tag of a message, and nobody else can forge one. SHA-384 is one
/// of the two hash functions of CNSA 2.0.
///
/// ```dart
/// final tag = HmacSha384.mac(key, message);
/// final genuine = HmacSha384.verify(key, message, tag);
/// ```
///
/// The key may have any length. A key longer than 128 bytes is hashed first,
/// as RFC 2104 specifies. A key of at least 48 random bytes gives the full
/// strength of the tag.
abstract final class HmacSha384 {
  /// Length of a tag in bytes.
  static const int length = Sha384.length;

  /// Returns the tag of [message] under [key].
  static Uint8List mac(List<int> key, List<int> message) =>
      hmac(Sha384.new, key, message);

  /// Whether [tag] is the tag of [message] under [key].
  ///
  /// Only a full tag of [length] bytes is accepted. The comparison takes the
  /// same time wherever the first wrong byte is.
  static bool verify(List<int> key, List<int> message, List<int> tag) =>
      tag.length == length && constantTimeEquals(mac(key, message), tag);
}

/// HMAC with SHA-512 (RFC 2104, FIPS 198-1).
///
/// The same as [HmacSha384] with SHA-512, the other hash function of
/// CNSA 2.0, and 64-byte tags.
abstract final class HmacSha512 {
  /// Length of a tag in bytes.
  static const int length = Sha512.length;

  /// Returns the tag of [message] under [key].
  static Uint8List mac(List<int> key, List<int> message) =>
      hmac(Sha512.new, key, message);

  /// Whether [tag] is the tag of [message] under [key].
  ///
  /// Only a full tag of [length] bytes is accepted. The comparison takes the
  /// same time wherever the first wrong byte is.
  static bool verify(List<int> key, List<int> message, List<int> tag) =>
      tag.length == length && constantTimeEquals(mac(key, message), tag);
}
