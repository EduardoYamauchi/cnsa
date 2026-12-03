// Times the public-key algorithms of CNSA 1.0 with package:pointycastle, a
// pure Dart library, so that they can be compared with package:cnsa on the
// same machine and the same compiler.
//
// The classical algorithms are the subject of this file.
// cnsa-audit: ignore-file

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

typedef Timing = ({
  String name,
  double median,
  double low,
  double high,
  int samples,
});

Timing measure(
  String name,
  void Function() operation, {
  int minimumSamples = 20,
  int warmUp = 3,
}) {
  for (var i = 0; i < warmUp; i++) {
    operation();
  }
  final samples = <int>[];
  final total = Stopwatch()..start();
  final single = Stopwatch();
  while (total.elapsedMilliseconds < 1000 || samples.length < minimumSamples) {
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

void main(List<String> arguments) {
  final seedSource = Random.secure();
  final random = FortunaRandom()
    ..seed(
      KeyParameter(
        Uint8List.fromList([
          for (var i = 0; i < 32; i++) seedSource.nextInt(256),
        ]),
      ),
    );
  final message = Uint8List(1024);

  // ECDH and ECDSA on P-384.
  final domain = ECDomainParameters('secp384r1');
  AsymmetricKeyPair<PublicKey, PrivateKey> ecKeyPair() =>
      (ECKeyGenerator()..init(
            ParametersWithRandom(ECKeyGeneratorParameters(domain), random),
          ))
          .generateKeyPair();
  final alice = ecKeyPair();
  final bob = ecKeyPair();
  final ecPrivate = alice.privateKey as ECPrivateKey;
  final ecPublic = alice.publicKey as ECPublicKey;
  final ecdsaSigner = ECDSASigner(SHA384Digest())
    ..init(
      true,
      ParametersWithRandom(
        PrivateKeyParameter<ECPrivateKey>(ecPrivate),
        random,
      ),
    );
  final ecSignature = ecdsaSigner.generateSignature(message) as ECSignature;
  final ecdsaVerifier = ECDSASigner(SHA384Digest())
    ..init(false, PublicKeyParameter<ECPublicKey>(ecPublic));
  if (!ecdsaVerifier.verifySignature(message, ecSignature))
    throw StateError('ECDSA self-check failed');

  // RSA with a 3072-bit modulus.
  AsymmetricKeyPair<PublicKey, PrivateKey> rsaKeyPair() =>
      (RSAKeyGenerator()..init(
            ParametersWithRandom(
              RSAKeyGeneratorParameters(BigInt.from(65537), 3072, 64),
              random,
            ),
          ))
          .generateKeyPair();
  final rsa = rsaKeyPair();
  final rsaPrivate = rsa.privateKey as RSAPrivateKey;
  final rsaPublic = rsa.publicKey as RSAPublicKey;
  const sha384Identifier = '0609608648016503040202';
  final rsaSigner = RSASigner(SHA384Digest(), sha384Identifier)
    ..init(true, PrivateKeyParameter<RSAPrivateKey>(rsaPrivate));
  final rsaSignature = rsaSigner.generateSignature(message);
  final rsaVerifier = RSASigner(SHA384Digest(), sha384Identifier)
    ..init(false, PublicKeyParameter<RSAPublicKey>(rsaPublic));
  if (!rsaVerifier.verifySignature(message, rsaSignature))
    throw StateError('RSA self-check failed');
  final secret = Uint8List.fromList([for (var i = 0; i < 32; i++) i]);
  final oaepEncrypt =
      OAEPEncoding.withCustomDigest(SHA384Digest.new, RSAEngine())..init(
        true,
        ParametersWithRandom(
          PublicKeyParameter<RSAPublicKey>(rsaPublic),
          random,
        ),
      );
  final wrapped = oaepEncrypt.process(secret);
  final oaepDecrypt = OAEPEncoding.withCustomDigest(
    SHA384Digest.new,
    RSAEngine(),
  )..init(false, PrivateKeyParameter<RSAPrivateKey>(rsaPrivate));

  final timings = [
    measure('ECDH P-384 key generation', ecKeyPair),
    measure('ECDH P-384 shared secret', () {
      (ECDHBasicAgreement()..init(ecPrivate)).calculateAgreement(
        bob.publicKey as ECPublicKey,
      );
    }),
    measure('ECDSA P-384 sign', () => ecdsaSigner.generateSignature(message)),
    measure(
      'ECDSA P-384 verify',
      () => ecdsaVerifier.verifySignature(message, ecSignature),
    ),
    measure(
      'RSA-3072 key generation',
      rsaKeyPair,
      minimumSamples: 10,
      warmUp: 1,
    ),
    measure('RSA-3072 OAEP encrypt', () => oaepEncrypt.process(secret)),
    measure('RSA-3072 OAEP decrypt', () => oaepDecrypt.process(wrapped)),
    measure('RSA-3072 sign', () => rsaSigner.generateSignature(message)),
    measure(
      'RSA-3072 verify',
      () => rsaVerifier.verifySignature(message, rsaSignature),
    ),
  ];

  stdout.writeln(
    const JsonEncoder.withIndent('  ').convert({
      'dart': Platform.version,
      'library': 'pointycastle 4.0.0',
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
}
