// Timings for every public operation.
//
// Usage:
//
//   dart compile exe benchmark/benchmark.dart -o /tmp/cnsa_benchmark
//   /tmp/cnsa_benchmark [--json]
//
// An ahead-of-time build shows what a release build of an application gets.
// `dart run benchmark/benchmark.dart` works too, but measures the JIT.
//
// Every operation is timed call by call for about one second. The report
// gives the median and the 5th and 95th percentiles, because a mean hides
// the pauses of the garbage collector and the spread of ML-DSA signing,
// whose running time varies by design.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

/// RFC 9858, appendix A, test case 1: LMS with SHA-256/192, tree height 5,
/// Winternitz width 8, without the HSS wrapper.
const String _lmsPublicKey =
    '0000000a00000008202122232425262728292a2b2c2d2e2f2c571450aed99cfb'
    '4f4ac285da14882796618314508b12d2';
const String _lmsMessage =
    '54657374206d65737361676520666f72205348413235362d3139320a';
const String _lmsSignature =
    '00000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3da'
    'e13b9f0875f09361dc77fcc4481ea463c073716249719193614b835b4694c059'
    'f12d3aedd34f3db93f3580fb88743b8b3d0648c0537b7a50e433d7ea9d6672ff'
    'fc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae76673ad1a1a52a900'
    '5dcf1bfb56fe16ff723627612f9a48f790f3c47a67f870b81e919d99919c8db4'
    '8168838cece0abfb683da48b9209868be8ec10c63d8bf80d36498dfc205dc45d'
    '0dd870572d6d8f1d90177cf5137b8bbf7bcb67a46f86f26cfa5a44cbcaa4e18d'
    'a099a98b0b3f96d5ac8ac375d8da2a7c248004ba11d7ac775b9218359cddab4c'
    'f8ccc6d54cb7e1b35a36ddc9265c087063d2fc6742a7177876476a324b03295b'
    'fed99f2eaf1f38970583c1b2b616aad0f31cd7a4b1bb0a51e477e94a01bbb4d6'
    'f8866e2528a159df3d6ce244d2b6518d1f0212285a3c2d4a927054a1e1620b5b'
    '02aab0c8c10ed48ae518ea73cba81fcfff88bff461dac51e7ab4ca75f47a6259'
    'd24820b9995792d139f61ae2a8186ae4e3c9bfe0af2cc717f424f41aa67f03fa'
    'edb0665115f2067a46843a4cbbd297d5e83bc1aafc18d1d03b3d894e8595a652'
    '6073f02ab0f08b99fd9eb208b59ff6317e5545e6f9ad5f9c183abd043d5acd6e'
    'b2dd4da3f02dbc3167b468720a4b8b92ddfe7960998bb7a0ecf2a26a37598299'
    '413f7b2aecd39a30cec527b4d9710c4473639022451f50d01c0457125da0fa44'
    '29c07dad859c846cbbd93ab5b91b01bc770b089cfede6f651e86dd7c15989c8b'
    '5321dea9ca608c71fd862323072b827cee7a7e28e4e2b999647233c3456944bb'
    '7aef9187c96b3f5b79fb98bc76c3574dd06f0e95685e5b3aef3a54c4155fe3ad'
    '817749629c30adbe897c4f4454c86c490000000ae9ca10eaa811b22ae07fb195'
    'e3590a334ea64209942fbae338d19f152182c807d3c40b189d3fcbea942f4468'
    '2439b191332d33ae0b761a2a8f984b56b2ac2fd4ab08223a69ed1f7719c7aa7e'
    '9eee96504b0e60c6bb5c942d695f0493eb25f80a5871cffd131d0e04ffe5065b'
    'c7875e82d34b40b69dd9f3c1';

Uint8List _hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

/// The timings of one operation, in microseconds.
typedef _Timing = ({
  String name,
  double median,
  double low,
  double high,
  int samples,
});

/// Times [operation] call by call for about one second.
_Timing _measure(String name, void Function() operation) {
  for (var i = 0; i < 5; i++) {
    operation();
  }
  final samples = <int>[];
  final total = Stopwatch()..start();
  final single = Stopwatch();
  while (total.elapsedMilliseconds < 1000 || samples.length < 20) {
    single
      ..reset()
      ..start();
    operation();
    single.stop();
    samples.add(single.elapsedMicroseconds);
  }
  samples.sort();
  double percentile(int percent) =>
      samples[(samples.length - 1) * percent ~/ 100].toDouble();
  return (
    name: name,
    median: percentile(50),
    low: percentile(5),
    high: percentile(95),
    samples: samples.length,
  );
}

String _format(double microseconds) => microseconds >= 1000
    ? '${(microseconds / 1000).toStringAsFixed(2)} ms'
    : '${microseconds.toStringAsFixed(0)} us';

void main(List<String> arguments) {
  final megabyte = Uint8List(1 << 20);

  final kem = MlKem1024.generateKeyPair();
  final sent = MlKem1024.encapsulate(kem.encapsulationKey);
  final kemPem = MlKem1024KeyCodec.privateKeyToPem(kem);

  final dsa = MlDsa87.generateKeyPair();
  final message = Uint8List(1024);
  final signature = MlDsa87.sign(dsa.privateKey, message);

  final cipher = Aes256Gcm(Aes256Gcm.generateKey());
  final nonce = Aes256Gcm.generateNonce();
  final sealed = cipher.seal(nonce: nonce, plaintext: megabyte);

  final lmsPublicKey = _hex(_lmsPublicKey);
  final lmsMessage = _hex(_lmsMessage);
  final lmsSignature = _hex(_lmsSignature);

  final timings = [
    _measure('ML-KEM-1024 key generation', MlKem1024.generateKeyPair),
    _measure(
      'ML-KEM-1024 encapsulate',
      () => MlKem1024.encapsulate(kem.encapsulationKey),
    ),
    _measure(
      'ML-KEM-1024 decapsulate',
      () => MlKem1024.decapsulate(kem.decapsulationKey, sent.ciphertext),
    ),
    _measure('ML-DSA-87 key generation', MlDsa87.generateKeyPair),
    _measure('ML-DSA-87 sign', () => MlDsa87.sign(dsa.privateKey, message)),
    _measure(
      'ML-DSA-87 verify',
      () => MlDsa87.verify(dsa.publicKey, message, signature),
    ),
    _measure(
      // The name of an LMS parameter set. cnsa-audit: ignore
      'LMS verify, SHA-256/192 H5 W8',
      () => Lms.verify(lmsPublicKey, lmsMessage, lmsSignature),
    ),
    _measure(
      'AES-256-GCM seal, 1 MiB',
      () => cipher.seal(nonce: nonce, plaintext: megabyte),
    ),
    _measure(
      'AES-256-GCM open, 1 MiB',
      () => cipher.open(nonce: nonce, ciphertext: sealed),
    ),
    _measure('SHA-384, 1 MiB', () => Sha384.hash(megabyte)),
    _measure('SHA-512, 1 MiB', () => Sha512.hash(megabyte)),
    _measure(
      'ML-KEM-1024 private key from PEM',
      () => MlKem1024KeyCodec.privateKeyFromPem(kemPem),
    ),
  ];

  if (arguments.contains('--json')) {
    stdout.writeln(
      const JsonEncoder.withIndent('  ').convert({
        'dart': Platform.version,
        'operatingSystem': Platform.operatingSystemVersion,
        'processors': Platform.numberOfProcessors,
        'unit': 'microseconds',
        'results': [
          for (final timing in timings)
            {
              'operation': timing.name,
              'median': timing.median,
              'p5': timing.low,
              'p95': timing.high,
              'samples': timing.samples,
            },
        ],
      }),
    );
    return;
  }

  stdout.writeln(
    '${'operation'.padRight(34)}${'median'.padLeft(11)}'
    '${'p5'.padLeft(11)}${'p95'.padLeft(11)}${'calls'.padLeft(8)}',
  );
  for (final timing in timings) {
    stdout.writeln(
      '${timing.name.padRight(34)}${_format(timing.median).padLeft(11)}'
      '${_format(timing.low).padLeft(11)}${_format(timing.high).padLeft(11)}'
      '${timing.samples.toString().padLeft(8)}',
    );
  }
}
