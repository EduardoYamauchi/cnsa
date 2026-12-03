// Rough timings for every public operation.
//
// Usage: dart run benchmark/benchmark.dart
//
// The numbers depend on the machine and on the compiler. Use an AOT build
// (`dart compile exe benchmark/benchmark.dart`) to see what a release build
// of an application gets.

import 'dart:io';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

/// Runs [operation] for about half a second and returns the mean time of one
/// call in microseconds.
double _measure(void Function() operation) {
  for (var i = 0; i < 5; i++) {
    operation();
  }
  final stopwatch = Stopwatch()..start();
  var iterations = 0;
  while (stopwatch.elapsedMilliseconds < 500) {
    operation();
    iterations++;
  }
  return stopwatch.elapsedMicroseconds / iterations;
}

void _report(String name, double microseconds) {
  final formatted = microseconds >= 1000
      ? '${(microseconds / 1000).toStringAsFixed(2)} ms'
      : '${microseconds.toStringAsFixed(1)} us';
  stdout.writeln('${name.padRight(28)} ${formatted.padLeft(12)}');
}

void main() {
  final megabyte = Uint8List(1 << 20);

  final kem = MlKem1024.generateKeyPair();
  final sent = MlKem1024.encapsulate(kem.encapsulationKey);
  _report('ML-KEM-1024 key generation', _measure(MlKem1024.generateKeyPair));
  _report(
    'ML-KEM-1024 encapsulate',
    _measure(() => MlKem1024.encapsulate(kem.encapsulationKey)),
  );
  _report(
    'ML-KEM-1024 decapsulate',
    _measure(
      () => MlKem1024.decapsulate(kem.decapsulationKey, sent.ciphertext),
    ),
  );

  final dsa = MlDsa87.generateKeyPair();
  final message = Uint8List(1024);
  final signature = MlDsa87.sign(dsa.privateKey, message);
  _report('ML-DSA-87 key generation', _measure(MlDsa87.generateKeyPair));
  _report(
    'ML-DSA-87 sign',
    _measure(() => MlDsa87.sign(dsa.privateKey, message)),
  );
  _report(
    'ML-DSA-87 verify',
    _measure(() => MlDsa87.verify(dsa.publicKey, message, signature)),
  );

  final cipher = Aes256Gcm(Aes256Gcm.generateKey());
  final nonce = Aes256Gcm.generateNonce();
  _report(
    'AES-256-GCM seal, 1 MiB',
    _measure(() => cipher.seal(nonce: nonce, plaintext: megabyte)),
  );
  _report('SHA-384, 1 MiB', _measure(() => Sha384.hash(megabyte)));
  _report('SHA-512, 1 MiB', _measure(() => Sha512.hash(megabyte)));
}
