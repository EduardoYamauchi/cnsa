@TestOn('vm')
library;

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

void main() {
  for (final (suite, fileName) in const [
    ('LMS-sigVer-1.0', 'lms_sigver.json'),
    ('LMS-sigVer-SP800-208', 'lms_sigver_sp800_208.json'),
  ]) {
    final groups = loadAcvpGroups(fileName);

    test('NIST ACVP $suite', () {
      var accepted = 0;
      var rejected = 0;
      for (final group in groups!) {
        final publicKey = hexDecode(group['publicKey']! as String);
        for (final testCase in casesOf(group)) {
          final expected = testCase['testPassed']! as bool;
          expect(
            Lms.verify(
              publicKey,
              hexDecode(testCase['message']! as String),
              hexDecode(testCase['signature']! as String),
            ),
            expected,
            reason:
                '${group['lmsMode']}, tcId ${testCase['tcId']} '
                '(${testCase['reason']})',
          );
          expected ? accepted++ : rejected++;
        }
      }
      expect(accepted, 2);
      expect(rejected, 6);
    }, skip: groups == null ? missingVectors : null);
  }
}
