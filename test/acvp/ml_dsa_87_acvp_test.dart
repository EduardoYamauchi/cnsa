@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cnsa/src/mldsa/codec.dart';
import 'package:cnsa/src/mldsa/ml_dsa_internal.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

/// Builds the message representative `mu` the way each ACVP group defines it.
///
/// With `externalMu` the vector supplies `mu` directly. The `internal`
/// interface hashes the message as given. The `external` interface is the
/// public API of FIPS 204 and prepends a zero byte, the context length and
/// the context.
Uint8List _messageRepresentative(
  AcvpGroup group,
  AcvpCase testCase,
  Uint8List publicKeyHash,
) {
  if (group['externalMu'] == true) {
    return hexDecode(testCase['mu']! as String);
  }
  final message = hexDecode(testCase['message']! as String);
  if (group['signatureInterface'] == 'internal') {
    return MlDsaInternal.messageRepresentative(publicKeyHash, [message]);
  }
  final context = hexDecode(testCase['context']! as String);
  return MlDsaInternal.messageRepresentative(publicKeyHash, [
    [0, context.length],
    context,
    message,
  ]);
}

void main() {
  final keyGeneration = loadAcvpGroups('ml_dsa_87_keygen.json');
  final signatureGeneration = loadAcvpGroups('ml_dsa_87_siggen.json');
  final signatureVerification = loadAcvpGroups('ml_dsa_87_sigver.json');

  group('NIST ACVP ML-DSA-87', () {
    test('key generation', () {
      final cases = keyGeneration!.expand(casesOf).toList();
      expect(cases, hasLength(25));
      for (final testCase in cases) {
        final (publicKey, privateKey) = MlDsaInternal.generateKeyPair(
          hexDecode(testCase['seed']! as String),
        );
        final reason = 'tcId ${testCase['tcId']}';
        expect(
          hexEncode(publicKey),
          (testCase['pk']! as String).toLowerCase(),
          reason: reason,
        );
        expect(
          hexEncode(privateKey),
          (testCase['sk']! as String).toLowerCase(),
          reason: reason,
        );
      }
    }, skip: keyGeneration == null ? missingVectors : null);

    test(
      'signature generation',
      () {
        var count = 0;
        for (final group in signatureGeneration!) {
          for (final testCase in casesOf(group)) {
            final key = DsaPrivateKey.tryDecode(
              hexDecode(testCase['sk']! as String),
            )!;
            // Deterministic groups use an all-zero randomizer.
            final randomizer = group['deterministic'] == true
                ? Uint8List(32)
                : hexDecode(testCase['rnd']! as String);
            final signature = MlDsaInternal.sign(
              key,
              _messageRepresentative(group, testCase, key.publicKeyHash),
              randomizer,
            );
            expect(
              hexEncode(signature),
              (testCase['signature']! as String).toLowerCase(),
              reason: 'tgId ${group['tgId']}, tcId ${testCase['tcId']}',
            );
            count++;
          }
        }
        expect(count, 90);
      },
      skip: signatureGeneration == null ? missingVectors : null,
    );

    test(
      'signature verification',
      () {
        var accepted = 0;
        var rejected = 0;
        for (final group in signatureVerification!) {
          for (final testCase in casesOf(group)) {
            final publicKey = hexDecode(testCase['pk']! as String);
            final isValid = MlDsaInternal.verify(
              publicKey,
              _messageRepresentative(
                group,
                testCase,
                MlDsaInternal.publicKeyHash(publicKey),
              ),
              hexDecode(testCase['signature']! as String),
            );
            expect(
              isValid,
              testCase['testPassed'],
              reason:
                  'tgId ${group['tgId']}, tcId ${testCase['tcId']} '
                  '(${testCase['reason']})',
            );
            isValid ? accepted++ : rejected++;
          }
        }
        expect(accepted + rejected, 45);
        expect(accepted, greaterThan(0));
        expect(rejected, greaterThan(0));
      },
      skip: signatureVerification == null ? missingVectors : null,
    );
  });
}
