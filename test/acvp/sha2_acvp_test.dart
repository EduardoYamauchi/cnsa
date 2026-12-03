@TestOn('vm')
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

/// Set this environment variable to run the large data tests, which hash
/// between 1 GiB and 8 GiB each and take several minutes.
const _largeDataVariable = 'CNSA_LARGE_DATA_TESTS';

typedef _Hash = Uint8List Function(List<int> data);

List<AcvpCase> _casesOfType(List<AcvpGroup> groups, String testType) => [
  for (final group in groups)
    if (group['testType'] == testType) ...casesOf(group),
];

/// Checks the functional cases: one message, one digest.
void _checkFunctional(List<AcvpGroup> groups, _Hash hash, int expectedCount) {
  final cases = _casesOfType(groups, 'AFT');
  expect(cases, hasLength(expectedCount));
  for (final testCase in cases) {
    final message = hexDecode(testCase['msg']! as String);
    // A zero-length message is published as one zero byte with len 0.
    final length = (testCase['len']! as int) >> 3;
    expect(
      hexEncode(hash(Uint8List.sublistView(message, 0, length))),
      (testCase['md']! as String).toLowerCase(),
      reason: 'tcId ${testCase['tcId']}',
    );
  }
}

/// Runs the Monte Carlo test of the ACVP SHA-2 specification.
///
/// Each of the 100 checkpoints is the result of 1000 chained hashes of the
/// three previous digests. The `alternate` version cuts or zero-pads every
/// message to the length of the initial seed.
void _checkMonteCarlo(List<AcvpGroup> groups, _Hash hash) {
  final group = groups.singleWhere((group) => group['testType'] == 'MCT');
  final alternate = group['mctVersion'] == 'alternate';
  for (final testCase in casesOf(group)) {
    var seed = hexDecode(testCase['msg']! as String);
    final messageLength = seed.length;
    final expected = (testCase['resultsArray']! as List<Object?>)
        .cast<String>();
    expect(expected, hasLength(100));

    for (var checkpoint = 0; checkpoint < expected.length; checkpoint++) {
      var a = seed;
      var b = seed;
      var c = seed;
      for (var i = 0; i < 1000; i++) {
        var message = Uint8List.fromList([...a, ...b, ...c]);
        if (alternate) {
          final fitted = Uint8List(messageLength);
          fitted.setRange(
            0,
            message.length < messageLength ? message.length : messageLength,
            message,
          );
          message = fitted;
        }
        a = b;
        b = c;
        c = hash(message);
      }
      seed = c;
      expect(
        hexEncode(seed),
        expected[checkpoint].toLowerCase(),
        reason: 'tcId ${testCase['tcId']}, checkpoint $checkpoint',
      );
    }
  }
}

/// Checks the large data cases: a short pattern repeated up to a length of
/// several gigabytes, fed to the hash in pieces.
void _checkLargeData(List<AcvpGroup> groups, Sha2 Function() create) {
  final cases = _casesOfType(groups, 'LDT');
  expect(cases, hasLength(4));
  for (final testCase in cases) {
    final content = hexDecode(testCase['content']! as String);
    final totalLength = (testCase['fullLength']! as int) >> 3;
    final chunk = Uint8List(content.length << 17);
    for (var offset = 0; offset < chunk.length; offset += content.length) {
      chunk.setRange(offset, offset + content.length, content);
    }
    expect(totalLength % chunk.length, 0);

    final hash = create();
    for (var done = 0; done < totalLength; done += chunk.length) {
      hash.update(chunk);
    }
    expect(
      hexEncode(hash.digest()),
      (testCase['md']! as String).toLowerCase(),
      reason: 'tcId ${testCase['tcId']}, $totalLength bytes',
    );
  }
}

void main() {
  final sha384 = loadAcvpGroups('sha2_384.json');
  final sha512 = loadAcvpGroups('sha2_512.json');
  final skipLargeData = Platform.environment.containsKey(_largeDataVariable)
      ? null
      : 'Set $_largeDataVariable to run. It hashes 15 GiB.';

  group('NIST ACVP SHA-384', () {
    test('functional cases', () {
      _checkFunctional(sha384!, Sha384.hash, 132);
    });

    test('Monte Carlo, standard version', () {
      _checkMonteCarlo(sha384!, Sha384.hash);
    });

    test(
      'large data',
      () => _checkLargeData(sha384!, Sha384.new),
      skip: skipLargeData,
      timeout: const Timeout(Duration(minutes: 30)),
    );
  }, skip: sha384 == null ? missingVectors : null);

  group('NIST ACVP SHA-512', () {
    test('functional cases', () {
      _checkFunctional(sha512!, Sha512.hash, 1024);
    });

    test('Monte Carlo, alternate version', () {
      _checkMonteCarlo(sha512!, Sha512.hash);
    });

    test(
      'large data',
      () => _checkLargeData(sha512!, Sha512.new),
      skip: skipLargeData,
      timeout: const Timeout(Duration(minutes: 30)),
    );
  }, skip: sha512 == null ? missingVectors : null);
}
