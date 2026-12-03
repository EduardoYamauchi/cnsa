@TestOn('vm')
library;

import 'package:cnsa/src/mlkem/ml_kem_internal.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

void main() {
  final keyGeneration = loadAcvpGroups('ml_kem_1024_keygen.json');
  final encapDecap = loadAcvpGroups('ml_kem_1024_encap_decap.json');

  List<AcvpCase> casesFor(String function) => [
    for (final group in encapDecap!)
      if (group['function'] == function) ...casesOf(group),
  ];

  group('NIST ACVP ML-KEM-1024', () {
    test('key generation', () {
      final cases = keyGeneration!.expand(casesOf).toList();
      expect(cases, hasLength(25));
      for (final testCase in cases) {
        final (
          encapsulationKey,
          decapsulationKey,
        ) = MlKemInternal.generateKeyPair(
          hexDecode(testCase['d']! as String),
          hexDecode(testCase['z']! as String),
        );
        final reason = 'tcId ${testCase['tcId']}';
        expect(
          hexEncode(encapsulationKey),
          (testCase['ek']! as String).toLowerCase(),
          reason: reason,
        );
        expect(
          hexEncode(decapsulationKey),
          (testCase['dk']! as String).toLowerCase(),
          reason: reason,
        );
      }
    }, skip: keyGeneration == null ? missingVectors : null);

    test('encapsulation', () {
      final cases = casesFor('encapsulation');
      expect(cases, hasLength(25));
      for (final testCase in cases) {
        final encapsulationKey = hexDecode(testCase['ek']! as String);
        expect(MlKemInternal.isValidEncapsulationKey(encapsulationKey), isTrue);
        final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
          encapsulationKey,
          hexDecode(testCase['m']! as String),
        );
        final reason = 'tcId ${testCase['tcId']}';
        expect(
          hexEncode(ciphertext),
          (testCase['c']! as String).toLowerCase(),
          reason: reason,
        );
        expect(
          hexEncode(sharedSecret),
          (testCase['k']! as String).toLowerCase(),
          reason: reason,
        );
      }
    }, skip: encapDecap == null ? missingVectors : null);

    test(
      'decapsulation, including implicit rejection',
      () {
        final cases = casesFor('decapsulation');
        expect(cases, hasLength(10));
        expect(
          cases.where((testCase) => testCase['testPassed'] == false),
          isNotEmpty,
          reason: 'the suite should contain modified ciphertexts',
        );
        for (final testCase in cases) {
          final decapsulationKey = hexDecode(testCase['dk']! as String);
          expect(
            MlKemInternal.isValidDecapsulationKey(decapsulationKey),
            isTrue,
          );
          final sharedSecret = MlKemInternal.decapsulate(
            decapsulationKey,
            hexDecode(testCase['c']! as String),
          );
          expect(
            hexEncode(sharedSecret),
            (testCase['k']! as String).toLowerCase(),
            reason: 'tcId ${testCase['tcId']} (${testCase['reason']})',
          );
        }
      },
      skip: encapDecap == null ? missingVectors : null,
    );

    test('encapsulation key check', () {
      final cases = casesFor('encapsulationKeyCheck');
      expect(cases, hasLength(10));
      for (final testCase in cases) {
        expect(
          MlKemInternal.isValidEncapsulationKey(
            hexDecode(testCase['ek']! as String),
          ),
          testCase['testPassed'],
          reason: 'tcId ${testCase['tcId']} (${testCase['reason']})',
        );
      }
    }, skip: encapDecap == null ? missingVectors : null);

    test('decapsulation key check', () {
      final cases = casesFor('decapsulationKeyCheck');
      expect(cases, hasLength(10));
      for (final testCase in cases) {
        expect(
          MlKemInternal.isValidDecapsulationKey(
            hexDecode(testCase['dk']! as String),
          ),
          testCase['testPassed'],
          reason: 'tcId ${testCase['tcId']} (${testCase['reason']})',
        );
      }
    }, skip: encapDecap == null ? missingVectors : null);
  });
}
