import 'selftest/checks.dart';

/// A self-test of this package on the device it runs on.
///
/// The conformance tests of the package run where the package is developed.
/// This runs where your application runs: on the phone, in the browser or on
/// the server, with the compiler and the build mode you ship. It answers one
/// question: does this build compute the same bytes the standards define?
///
/// ```dart
/// final report = CnsaSelfTest.run();
/// if (!report.passed) {
///   throw StateError('cnsa self-test failed:\n$report');
/// }
/// ```
///
/// Each algorithm is run on fixed inputs and compared with a known answer.
/// The checks that can refuse an input also get a damaged one and must
/// refuse it. The platform's secure random number generator is asked for
/// two values, which must differ.
///
/// A run takes a fraction of a second on a current phone or laptop. Run it
/// once at startup, or as a test of your own project.
///
/// This is not the self-test of a FIPS 140-3 module. The package is not
/// validated, and a passing run shows that the code computes correctly on
/// this device and nothing about side channels.
abstract final class CnsaSelfTest {
  /// Runs every check and returns one result for each.
  ///
  /// Never throws. A check that throws is reported as failed, with the text
  /// of what it threw.
  static SelfTestReport run() => runSelfTestChecks(selfTestChecks);
}

/// The results of [CnsaSelfTest.run].
final class SelfTestReport {
  /// Creates a report from the [results] of its checks.
  ///
  /// [CnsaSelfTest.run] creates the reports of this package. The constructor
  /// is public so that an application can build one in its own tests, for
  /// example to show what its screen looks like when a check fails.
  SelfTestReport(Iterable<SelfTestResult> results)
    : results = List.unmodifiable(results);

  /// One result for each check, in the order the checks ran.
  final List<SelfTestResult> results;

  /// Whether every check passed.
  bool get passed => results.every((result) => result.passed);

  /// The checks that failed. Empty when [passed] is `true`.
  List<SelfTestResult> get failures => [
    for (final result in results)
      if (!result.passed) result,
  ];

  /// One line for each check, in the format of [SelfTestResult.toString].
  @override
  String toString() => results.join('\n');
}

/// The outcome of one check of the self-test.
final class SelfTestResult {
  /// Creates the result of the check called [name].
  const SelfTestResult({
    required this.name,
    required this.passed,
    required this.elapsed,
    this.error,
  });

  /// What was checked, for example `ML-KEM-1024 key generation`.
  ///
  /// The names are written for people. A later version may reword them or
  /// add checks, so do not match on them.
  final String name;

  /// Whether the check gave the expected answer.
  final bool passed;

  /// How long the check took.
  final Duration elapsed;

  /// The text of what the check threw, or `null` if it threw nothing.
  ///
  /// A check that returns a wrong answer fails with no error.
  final String? error;

  /// `PASS` or `FAIL`, the name, the time in milliseconds and the error, if
  /// there is one.
  @override
  String toString() {
    final outcome = passed ? 'PASS' : 'FAIL';
    final suffix = error == null ? '' : ': $error';
    return '$outcome $name (${elapsed.inMilliseconds} ms)$suffix';
  }
}
