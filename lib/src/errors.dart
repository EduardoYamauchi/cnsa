/// Base type of every exception this package throws for bad input data.
///
/// These exceptions describe data that failed a cryptographic check, such as
/// a tampered ciphertext or a malformed key received from a peer. Misuse of
/// the API by the caller, for example a nonce of the wrong length, is reported
/// with [ArgumentError] instead.
sealed class CnsaException implements Exception {
  const CnsaException(this.message);

  /// Human readable description of what was rejected.
  ///
  /// The text never contains key material or plaintext.
  final String message;

  @override
  String toString() => '$_name: $message';

  /// The name of the class, written out because a minified web build
  /// renames classes and `runtimeType` would print the short name.
  String get _name => switch (this) {
    InvalidKeyException() => 'InvalidKeyException',
    InvalidCiphertextException() => 'InvalidCiphertextException',
    AuthenticationException() => 'AuthenticationException',
  };
}

/// Thrown when a key has the wrong length or fails the validity checks of its
/// standard.
final class InvalidKeyException extends CnsaException {
  /// Creates an exception describing why a key was rejected.
  const InvalidKeyException(super.message);
}

/// Thrown when a KEM ciphertext has the wrong length for its parameter set.
final class InvalidCiphertextException extends CnsaException {
  /// Creates an exception describing why a ciphertext was rejected.
  const InvalidCiphertextException(super.message);
}

/// Thrown when authenticated decryption fails.
///
/// The ciphertext, the tag, the nonce, the associated data or the key do not
/// match what was used to encrypt. No plaintext is released in that case.
final class AuthenticationException extends CnsaException {
  /// Creates an exception describing an authentication failure.
  const AuthenticationException(super.message);
}
