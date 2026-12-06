import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/selftest/checks.dart';
import 'package:test/test.dart';

void main() {
  group('CnsaSelfTest.run', () {
    final report = CnsaSelfTest.run();

    test('passes on this platform', () {
      expect(report.failures, isEmpty, reason: '$report');
      expect(report.passed, isTrue);
    });

    test('covers every algorithm of the package', () {
      expect(
        [for (final result in report.results) result.name],
        [
          'SHA-384',
          'SHA-512',
          'AES-256-GCM',
          'ML-KEM-1024 key generation',
          'ML-KEM-1024 encapsulation and decapsulation',
          'ML-DSA-87 key generation',
          'ML-DSA-87 signing and verification',
          'LMS verification',
          'HMAC-SHA-384 and HKDF-SHA-384',
          'Secure random number generator',
        ],
      );
    });

    test('reports no error and a time for a check that passes', () {
      for (final result in report.results) {
        expect(result.error, isNull, reason: result.name);
        expect(result.elapsed, greaterThanOrEqualTo(Duration.zero));
        expect('$result', startsWith('PASS ${result.name} ('));
        expect('$result', endsWith(' ms)'));
      }
    });

    test('prints one line for each check', () {
      expect('$report'.split('\n'), hasLength(report.results.length));
    });

    test('returns a list of results that cannot be changed', () {
      expect(report.results.clear, throwsUnsupportedError);
    });
  });

  group('a failing check', () {
    final report = runSelfTestChecks({
      'right answer': () => true,
      'wrong answer': () => false,
      'rejected data': () => throw const InvalidKeyException('bad key'),
      'missing generator': () => throw UnsupportedError('no secure random'),
      'last one': () => true,
    });

    test('fails the report and is listed', () {
      expect(report.passed, isFalse);
      expect(
        [for (final result in report.failures) result.name],
        ['wrong answer', 'rejected data', 'missing generator'],
      );
    });

    test('does not stop the checks after it', () {
      expect(report.results, hasLength(5));
      expect(report.results.last.name, 'last one');
      expect(report.results.last.passed, isTrue);
    });

    test('has no error when the answer was wrong', () {
      final result = report.results[1];
      expect(result.passed, isFalse);
      expect(result.error, isNull);
      expect('$result', startsWith('FAIL wrong answer ('));
      expect('$result', endsWith(' ms)'));
    });

    test('carries the text of an exception', () {
      final result = report.results[2];
      expect(result.passed, isFalse);
      expect(result.error, 'InvalidKeyException: bad key');
      expect('$result', endsWith(' ms): InvalidKeyException: bad key'));
    });

    test('carries the text of an error', () {
      final result = report.results[3];
      expect(result.passed, isFalse);
      expect(result.error, contains('no secure random'));
    });

    test('shows in the text of the report', () {
      final lines = '$report'.split('\n');
      expect(lines.where((line) => line.startsWith('PASS ')), hasLength(2));
      expect(lines.where((line) => line.startsWith('FAIL ')), hasLength(3));
    });
  });

  test('a report can be built by an application', () {
    const failed = SelfTestResult(
      name: 'SHA-384',
      passed: false,
      elapsed: Duration(milliseconds: 3),
    );
    final report = SelfTestReport([failed]);
    expect(report.passed, isFalse);
    expect(report.failures, [failed]);
    expect('$report', 'FAIL SHA-384 (3 ms)');
    expect(SelfTestReport(const []).passed, isTrue);
  });
}
