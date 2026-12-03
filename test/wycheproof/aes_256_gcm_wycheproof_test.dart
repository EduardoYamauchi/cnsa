@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

void main() {
  final groups = loadWycheproofGroups('aes_256_gcm_test.json');

  test('Wycheproof AES-256-GCM', () {
    final cases = groups!.expand(casesOf).toList();
    expect(cases, hasLength(66));
    var rejected = 0;

    for (final testCase in cases) {
      final reason = 'tcId ${testCase['tcId']} (${testCase['comment']})';
      final cipher = Aes256Gcm(hexDecode(testCase['key']! as String));
      final nonce = hexDecode(testCase['iv']! as String);
      final associatedData = hexDecode(testCase['aad']! as String);
      final message = hexDecode(testCase['msg']! as String);
      final sealed = Uint8List.fromList([
        ...hexDecode(testCase['ct']! as String),
        ...hexDecode(testCase['tag']! as String),
      ]);

      Uint8List open() => cipher.open(
        nonce: nonce,
        ciphertext: sealed,
        associatedData: associatedData,
      );

      if (testCase['result'] == 'valid') {
        expect(
          cipher.seal(
            nonce: nonce,
            plaintext: message,
            associatedData: associatedData,
          ),
          sealed,
          reason: reason,
        );
        expect(open(), message, reason: reason);
      } else {
        expect(testCase['result'], 'invalid', reason: reason);
        expect(open, throwsA(isA<AuthenticationException>()), reason: reason);
        rejected++;
      }
    }
    expect(rejected, greaterThan(20));
  }, skip: groups == null ? missingWycheproofVectors : null);
}
