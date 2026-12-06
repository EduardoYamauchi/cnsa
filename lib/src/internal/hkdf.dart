import 'dart:typed_data';

import '../sha2.dart';
import 'hmac.dart';

/// HKDF-Expand with the hash that [newHash] creates (RFC 5869, section 2.3).
Uint8List hkdfExpand(
  Sha2 Function() newHash,
  List<int> pseudoRandomKey,
  int length,
  List<int> info,
) {
  final hashLength = newHash().digestLength;
  if (pseudoRandomKey.length < hashLength) {
    throw ArgumentError.value(
      pseudoRandomKey.length,
      'pseudoRandomKey',
      'Shorter than the $hashLength bytes RFC 5869 requires',
    );
  }
  if (length < 0 || length > 255 * hashLength) {
    throw ArgumentError.value(length, 'length', 'Out of range for HKDF');
  }
  final output = Uint8List(length);
  var previous = Uint8List(0);
  var offset = 0;
  for (var counter = 1; offset < length; counter++) {
    final block = Uint8List(previous.length + info.length + 1)
      ..setAll(0, previous)
      ..setAll(previous.length, info);
    block[block.length - 1] = counter;
    previous = hmac(newHash, pseudoRandomKey, block);
    final take = length - offset < hashLength ? length - offset : hashLength;
    output.setRange(offset, offset + take, previous);
    offset += take;
  }
  return output;
}
