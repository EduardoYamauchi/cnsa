// Prints the digests pinned by test/portable_kat_test.dart.
//
// Run it on the Dart VM after the ACVP conformance tests pass, then paste the
// output into the test. The test then proves that every other platform,
// JavaScript and WebAssembly included, computes the same bytes as the VM.
//
// Usage: dart run tool/print_portable_kat.dart

import 'dart:io';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/mlkem/ml_kem_internal.dart';

Uint8List _pattern(int length, int seed) => Uint8List.fromList([
  for (var i = 0; i < length; i++) (i * 131 + seed) & 0xff,
]);

String _digest(List<int> bytes) => [
  for (final byte in Sha384.hash(bytes)) byte.toRadixString(16).padLeft(2, '0'),
].join();

void main() {
  final kem = MlKem1024.keyPairFromSeed(_pattern(64, 11));
  final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
    kem.encapsulationKey,
    _pattern(32, 12),
  );
  final dsa = MlDsa87.keyPairFromSeed(_pattern(32, 13));
  final signature = MlDsa87.sign(
    dsa.privateKey,
    _pattern(100, 14),
    context: _pattern(10, 15),
    deterministic: true,
  );
  final values = {
    'kemEncapsulationKey': kem.encapsulationKey,
    'kemDecapsulationKey': kem.decapsulationKey,
    'kemCiphertext': ciphertext,
    'kemSharedSecret': sharedSecret,
    'dsaPublicKey': dsa.publicKey,
    'dsaPrivateKey': dsa.privateKey,
    'dsaSignature': signature,
  };
  for (final MapEntry(:key, :value) in values.entries) {
    stdout.writeln("const $key =\n    '${_digest(value)}';");
  }
}
