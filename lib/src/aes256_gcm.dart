import 'dart:typed_data';

import 'errors.dart';
import 'internal/aes256.dart';
import 'internal/bytes.dart';
import 'internal/ghash.dart';

const int _mask32 = 0xffffffff;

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
/// final sealed = cipher.sealMessage(plaintext: message);
/// final opened = cipher.openMessage(message: sealed);
/// ```
///
/// [sealMessage] picks a fresh random nonce and stores it in front of the
/// ciphertext, so there is no nonce to manage. Use [seal] and [open] when a
/// protocol defines its own nonces or keeps them apart from the ciphertext.
///
/// **Never use the same nonce twice with the same key.** A repeated nonce
/// reveals the XOR of the two plaintexts and lets an attacker forge messages.
/// Random nonces, from [sealMessage] or [generateNonce], are safe for up to
/// 2^32 messages per key (NIST SP 800-38D, section 8.3). Rotate the key
/// before that.
final class Aes256Gcm {
  /// Creates a cipher for the 32-byte [key].
  ///
  /// Throws [InvalidKeyException] if the key is not exactly 32 bytes long.
  Aes256Gcm(Uint8List key) : _cipher = Aes256(_checkKey(key)) {
    // The hash subkey H is the encryption of the all-zero block.
    final h = Uint8List(16);
    _cipher.encryptBlock(h, h);
    _hashKey = GhashKey(h);
  }

  /// Key length in bytes.
  static const int keyLength = 32;

  /// Nonce length in bytes.
  static const int nonceLength = 12;

  /// Authentication tag length in bytes.
  static const int tagLength = 16;

  /// Number of bytes [sealMessage] adds to the plaintext: the nonce and the
  /// tag.
  static const int messageOverhead = nonceLength + tagLength;

  /// Largest plaintext GCM can encrypt under one nonce, in bytes.
  static const int maxPlaintextLength = 0xfffffffe0;

  final Aes256 _cipher;

  late final GhashKey _hashKey;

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
    _checkPlaintext(plaintext);
    final output = Uint8List(plaintext.length + tagLength);
    _sealInto(output, nonce, plaintext, associatedData);
    return output;
  }

  /// Encrypts [plaintext] under a fresh random nonce and returns one
  /// self-contained message: the 12-byte nonce, the ciphertext and the
  /// 16-byte authentication tag, in that order.
  ///
  /// The nonce is generated here, so it cannot be reused by mistake, and it
  /// travels inside the message, so there is nothing else to store or send.
  /// The result is [messageOverhead] bytes longer than the plaintext.
  /// Decrypt it with [openMessage].
  ///
  /// [associatedData] is authenticated but not encrypted. Pass the same value
  /// to [openMessage].
  ///
  /// A random nonce is safe for up to 2^32 messages per key (NIST
  /// SP 800-38D, section 8.3). Rotate the key before that.
  ///
  /// Throws [ArgumentError] if the plaintext is longer than
  /// [maxPlaintextLength].
  Uint8List sealMessage({
    required Uint8List plaintext,
    Uint8List? associatedData,
  }) {
    _checkPlaintext(plaintext);
    final nonce = generateNonce();
    final message = Uint8List(plaintext.length + messageOverhead)
      ..setRange(0, nonceLength, nonce);
    _sealInto(
      Uint8List.sublistView(message, nonceLength),
      nonce,
      plaintext,
      associatedData,
    );
    return message;
  }

  /// Verifies and decrypts a [message] made by [sealMessage].
  ///
  /// [associatedData] must match the value passed to [sealMessage].
  ///
  /// Throws [AuthenticationException] if anything was altered, the key is
  /// wrong or the message is too short to hold a nonce and a tag. No
  /// plaintext is returned in that case.
  Uint8List openMessage({
    required Uint8List message,
    Uint8List? associatedData,
  }) {
    if (message.length < messageOverhead) {
      throw const AuthenticationException(
        'Message is shorter than a nonce and an authentication tag.',
      );
    }
    return open(
      nonce: Uint8List.sublistView(message, 0, nonceLength),
      ciphertext: Uint8List.sublistView(message, nonceLength),
      associatedData: associatedData,
    );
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

  static void _checkPlaintext(Uint8List plaintext) {
    if (plaintext.length > maxPlaintextLength) {
      throw ArgumentError.value(
        plaintext.length,
        'plaintext.length',
        'GCM cannot encrypt more than $maxPlaintextLength bytes per nonce',
      );
    }
  }

  /// Writes the ciphertext of [plaintext] and its tag to [output], which is
  /// [tagLength] bytes longer than the plaintext.
  void _sealInto(
    Uint8List output,
    Uint8List nonce,
    Uint8List plaintext,
    Uint8List? associatedData,
  ) {
    _applyKeystream(nonce, plaintext, output);
    final tag = _computeTag(
      nonce,
      associatedData,
      Uint8List.sublistView(output, 0, plaintext.length),
    );
    output.setRange(plaintext.length, output.length, tag);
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
  /// The cipher encrypts two blocks per call, so the counter advances in
  /// pairs.
  void _applyKeystream(Uint8List nonce, Uint8List input, Uint8List output) {
    final counterBlocks = Uint8List(32)
      ..setRange(0, nonceLength, nonce)
      ..setRange(16, 16 + nonceLength, nonce);
    final counterView = ByteData.sublistView(counterBlocks);
    final keystream = Uint8List(32);
    var counter = 2;
    for (var offset = 0; offset < input.length; offset += 32) {
      counterView
        ..setUint32(12, counter)
        ..setUint32(28, counter + 1);
      counter += 2;
      _cipher.encryptTwoBlocks(counterBlocks, keystream);
      final end = offset + 32 < input.length ? offset + 32 : input.length;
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
      _hashKey.multiply(y);
    }
  }
}
