import 'dart:typed_data';

import '../sha2.dart';

/// HMAC with the hash that [newHash] creates (RFC 2104, section 2).
///
/// Both hashes of this package have blocks of 128 bytes.
Uint8List hmac(Sha2 Function() newHash, List<int> key, List<int> message) {
  const blockLength = Sha2.blockLength;
  final blockKey = Uint8List(blockLength);
  if (key.length > blockLength) {
    final digest = (newHash()..update(key)).digest();
    blockKey.setRange(0, digest.length, digest);
  } else {
    blockKey.setRange(0, key.length, key);
  }
  final innerPad = Uint8List(blockLength);
  final outerPad = Uint8List(blockLength);
  for (var i = 0; i < blockLength; i++) {
    innerPad[i] = blockKey[i] ^ 0x36;
    outerPad[i] = blockKey[i] ^ 0x5c;
  }
  final inner = newHash()
    ..update(innerPad)
    ..update(message);
  final outer = newHash()
    ..update(outerPad)
    ..update(inner.digest());
  return outer.digest();
}
