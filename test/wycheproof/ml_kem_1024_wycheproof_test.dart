@TestOn('vm')
library;

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/mlkem/ml_kem_internal.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

String _reason(AcvpCase testCase) =>
    'tcId ${testCase['tcId']} (${testCase['comment'] ?? testCase['flags']})';

void main() {
  final decapsulation = loadWycheproofGroups('mlkem_1024_test.json');
  final encapsulation = loadWycheproofGroups('mlkem_1024_encaps_test.json');
  final keyGeneration = loadWycheproofGroups(
    'mlkem_1024_keygen_seed_test.json',
  );
  final expandedKey = loadWycheproofGroups(
    'mlkem_1024_semi_expanded_decaps_test.json',
  );

  group(
    'Wycheproof ML-KEM-1024',
    () {
      test('key generation from a seed', () {
        final cases = keyGeneration!.expand(casesOf).toList();
        expect(cases, hasLength(100));
        for (final testCase in cases) {
          final keyPair = MlKem1024.keyPairFromSeed(
            hexDecode(testCase['seed']! as String),
          );
          expect(
            hexEncode(keyPair.encapsulationKey),
            testCase['ek'],
            reason: _reason(testCase),
          );
          expect(
            hexEncode(keyPair.decapsulationKey),
            testCase['dk'],
            reason: _reason(testCase),
          );
        }
      });

      test('decapsulation with a key given as a seed', () {
        final cases = decapsulation!.expand(casesOf).toList();
        expect(cases, hasLength(202));
        var rejected = 0;

        for (final testCase in cases) {
          final reason = _reason(testCase);
          final seed = hexDecode(testCase['seed']! as String);
          final ciphertext = hexDecode(testCase['c']! as String);

          if (testCase['result'] == 'invalid') {
            rejected++;
            if (seed.length != MlKem1024.seedLength) {
              expect(
                () => MlKem1024.keyPairFromSeed(seed),
                throwsArgumentError,
                reason: reason,
              );
            } else {
              final keyPair = MlKem1024.keyPairFromSeed(seed);
              expect(
                () =>
                    MlKem1024.decapsulate(keyPair.decapsulationKey, ciphertext),
                throwsA(isA<InvalidCiphertextException>()),
                reason: reason,
              );
            }
            continue;
          }

          expect(testCase['result'], 'valid', reason: reason);
          final keyPair = MlKem1024.keyPairFromSeed(seed);
          if (testCase['ek'] case final String encapsulationKey) {
            expect(
              hexEncode(keyPair.encapsulationKey),
              encapsulationKey,
              reason: reason,
            );
          }
          expect(
            hexEncode(
              MlKem1024.decapsulate(keyPair.decapsulationKey, ciphertext),
            ),
            testCase['K'],
            reason: reason,
          );
        }
        expect(rejected, 40);
      });

      test('encapsulation and encapsulation key validation', () {
        final cases = encapsulation!.expand(casesOf).toList();
        expect(cases, hasLength(269));
        var rejected = 0;

        for (final testCase in cases) {
          final reason = _reason(testCase);
          final encapsulationKey = hexDecode(testCase['ek']! as String);

          if (testCase['result'] == 'invalid') {
            rejected++;
            expect(
              () => MlKem1024.encapsulate(encapsulationKey),
              throwsA(isA<InvalidKeyException>()),
              reason: reason,
            );
            continue;
          }

          expect(testCase['result'], 'valid', reason: reason);
          expect(
            MlKemInternal.isValidEncapsulationKey(encapsulationKey),
            isTrue,
            reason: reason,
          );
          final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
            encapsulationKey,
            hexDecode(testCase['m']! as String),
          );
          expect(hexEncode(ciphertext), testCase['c'], reason: reason);
          expect(hexEncode(sharedSecret), testCase['K'], reason: reason);
        }
        expect(rejected, 136);
      });

      test('decapsulation with an expanded key', () {
        final cases = expandedKey!.expand(casesOf).toList();
        expect(cases, hasLength(9));
        var rejected = 0;

        for (final testCase in cases) {
          final reason = _reason(testCase);
          final decapsulationKey = hexDecode(testCase['dk']! as String);
          final ciphertext = hexDecode(testCase['c']! as String);

          if (testCase['result'] == 'invalid') {
            rejected++;
            expect(
              () => MlKem1024.decapsulate(decapsulationKey, ciphertext),
              throwsA(isA<CnsaException>()),
              reason: reason,
            );
            continue;
          }

          expect(testCase['result'], 'valid', reason: reason);
          expect(
            hexEncode(MlKem1024.decapsulate(decapsulationKey, ciphertext)),
            testCase['K'],
            reason: reason,
          );
        }
        expect(rejected, 6);
      });
    },
    skip: decapsulation == null ? missingWycheproofVectors : null,
  );
}
