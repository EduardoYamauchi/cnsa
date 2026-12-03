@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/mldsa/codec.dart';
import 'package:cnsa/src/mldsa/ml_dsa_internal.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

String _reason(AcvpCase testCase) =>
    'tcId ${testCase['tcId']} (${testCase['comment']})';

Uint8List? _optionalHex(AcvpCase testCase, String field) =>
    switch (testCase[field]) {
      final String value => hexDecode(value),
      _ => null,
    };

/// Runs the signing cases of one group against [privateKey].
///
/// Returns the number of cases that the vectors mark as invalid.
int _checkSigning(AcvpGroup group, Uint8List publicKey, Uint8List privateKey) {
  // Null for a key whose secret vectors are out of range.
  final key = DsaPrivateKey.tryDecode(privateKey);
  final publicKeyHash = MlDsaInternal.publicKeyHash(publicKey);
  var rejected = 0;

  for (final testCase in casesOf(group)) {
    final reason = _reason(testCase);
    final message = _optionalHex(testCase, 'msg');
    final context = _optionalHex(testCase, 'ctx');
    final expectedMu = _optionalHex(testCase, 'mu');
    final randomizer = _optionalHex(testCase, 'rnd');

    if (testCase['result'] == 'invalid') {
      rejected++;
      expect(
        () => MlDsa87.sign(
          privateKey,
          message!,
          context: context,
          deterministic: true,
        ),
        key == null ? throwsA(isA<InvalidKeyException>()) : throwsArgumentError,
        reason: reason,
      );
      continue;
    }
    expect(testCase['result'], 'valid', reason: reason);

    // A case without a message supplies the message representative itself,
    // for the internal signing function.
    final Uint8List mu;
    if (message == null) {
      mu = expectedMu!;
    } else {
      final usedContext = context ?? Uint8List(0);
      mu = MlDsaInternal.messageRepresentative(publicKeyHash, [
        [0, usedContext.length],
        usedContext,
        message,
      ]);
      if (expectedMu != null) expect(mu, expectedMu, reason: reason);
    }

    final signature = MlDsaInternal.sign(
      key!,
      mu,
      randomizer ?? Uint8List(MlDsa87.seedLength),
    );
    expect(hexEncode(signature), testCase['sig'], reason: reason);
    expect(
      MlDsaInternal.verify(publicKey, mu, signature),
      isTrue,
      reason: reason,
    );

    // The public API must agree whenever the case can be expressed with it.
    if (message != null && randomizer == null) {
      expect(
        hexEncode(
          MlDsa87.sign(
            privateKey,
            message,
            context: context,
            deterministic: true,
          ),
        ),
        testCase['sig'],
        reason: reason,
      );
    }
  }
  return rejected;
}

void main() {
  final signWithSeed = loadWycheproofGroups('mldsa_87_sign_seed_test.json');
  final signWithKey = loadWycheproofGroups('mldsa_87_sign_noseed_test.json');
  final verification = loadWycheproofGroups('mldsa_87_verify_test.json');

  group(
    'Wycheproof ML-DSA-87',
    () {
      test('signing with a key given as a seed', () {
        expect(signWithSeed!.expand(casesOf), hasLength(96));
        var rejected = 0;
        for (final group in signWithSeed) {
          final seed = hexDecode(group['privateSeed']! as String);
          if (seed.length != MlDsa87.seedLength) {
            for (final testCase in casesOf(group)) {
              expect(testCase['result'], 'invalid', reason: _reason(testCase));
              rejected++;
            }
            expect(() => MlDsa87.keyPairFromSeed(seed), throwsArgumentError);
            continue;
          }
          final keyPair = MlDsa87.keyPairFromSeed(seed);
          expect(hexEncode(keyPair.publicKey), group['publicKey']);
          rejected += _checkSigning(
            group,
            keyPair.publicKey,
            keyPair.privateKey,
          );
        }
        expect(rejected, 4);
      });

      test('signing with an expanded key', () {
        expect(signWithKey!.expand(casesOf), hasLength(69));
        var rejected = 0;
        for (final group in signWithKey) {
          final privateKey = hexDecode(group['privateKey']! as String);
          if (privateKey.length != MlDsa87.privateKeyLength) {
            for (final testCase in casesOf(group)) {
              expect(testCase['result'], 'invalid', reason: _reason(testCase));
              rejected++;
              expect(
                () => MlDsa87.sign(
                  privateKey,
                  hexDecode(testCase['msg']! as String),
                  deterministic: true,
                ),
                throwsA(isA<InvalidKeyException>()),
                reason: _reason(testCase),
              );
            }
            continue;
          }
          final publicKey = hexDecode(group['publicKey']! as String);
          rejected += _checkSigning(group, publicKey, privateKey);
        }
        expect(rejected, 5);
      });

      test('PKCS #8 and SubjectPublicKeyInfo encodings', () {
        var privateKeys = 0;
        for (final group in signWithSeed!) {
          final encoded = group['privateKeyPkcs8'];
          if (encoded is! String) continue;
          final der = hexDecode(encoded);
          final seed = hexDecode(group['privateSeed']! as String);
          if (seed.length != MlDsa87.seedLength) {
            expect(
              () => MlDsa87KeyCodec.privateKeyFromDer(der),
              throwsA(isA<InvalidKeyException>()),
            );
            continue;
          }
          final keyPair = MlDsa87KeyCodec.privateKeyFromDer(der);
          expect(keyPair.seed, seed);
          expect(hexEncode(keyPair.publicKey), group['publicKey']);
          expect(MlDsa87KeyCodec.privateKeyToDer(keyPair), der);
          privateKeys++;
        }
        expect(privateKeys, 27);

        var publicKeys = 0;
        var rejected = 0;
        for (final group in verification!) {
          final der = hexDecode(group['publicKeyDer']! as String);
          final publicKey = hexDecode(group['publicKey']! as String);
          if (publicKey.length != MlDsa87.publicKeyLength) {
            expect(
              () => MlDsa87KeyCodec.publicKeyFromDer(der),
              throwsA(isA<InvalidKeyException>()),
            );
            rejected++;
            continue;
          }
          expect(MlDsa87KeyCodec.publicKeyFromDer(der), publicKey);
          expect(MlDsa87KeyCodec.publicKeyToDer(publicKey), der);
          publicKeys++;
        }
        expect(publicKeys, 22);
        expect(rejected, 4);
      });

      test('verification', () {
        final cases = verification!.expand(casesOf).toList();
        expect(cases, hasLength(241));
        var rejected = 0;

        for (final group in verification) {
          final publicKey = hexDecode(group['publicKey']! as String);
          for (final testCase in casesOf(group)) {
            final reason = _reason(testCase);
            final message = hexDecode(testCase['msg']! as String);
            final signature = hexDecode(testCase['sig']! as String);
            final context = _optionalHex(testCase, 'ctx');
            final expected = testCase['result'] == 'valid';
            if (!expected) {
              expect(testCase['result'], 'invalid', reason: reason);
              rejected++;
            }

            // The API refuses a context or a key of an impossible length with
            // an error. Any other bad input is reported as a failed check.
            bool verify() {
              try {
                return MlDsa87.verify(
                  publicKey,
                  message,
                  signature,
                  context: context,
                );
              } on ArgumentError {
                expect((context?.length ?? 0) > 255, isTrue, reason: reason);
                return false;
              } on InvalidKeyException {
                expect(
                  publicKey.length,
                  isNot(MlDsa87.publicKeyLength),
                  reason: reason,
                );
                return false;
              }
            }

            expect(verify(), expected, reason: reason);
          }
        }
        expect(rejected, greaterThan(100));
      });
    },
    skip: signWithSeed == null ? missingWycheproofVectors : null,
  );
}
