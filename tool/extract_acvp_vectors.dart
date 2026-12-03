// Extracts the CNSA 2.0 subset of the NIST ACVP test vectors.
//
// The ACVP-Server repository publishes vectors for every parameter set of
// ML-KEM and ML-DSA. This tool keeps only what applies to this package:
// ML-KEM-1024 and ML-DSA-87 in pure mode. The pre-hash variant HashML-DSA is
// left out because the package does not implement it. It also keeps the
// SHA-384 and SHA-512 cases whose length is a whole number of bytes, and
// the LMS signature verification cases.
//
// Usage:
//
//   dart run tool/extract_acvp_vectors.dart <json-files-dir> <commit>
//
// where <json-files-dir> is a checkout of
// https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
// and <commit> is the commit hash of that checkout. The output goes to
// test/vectors/.

import 'dart:convert';
import 'dart:io';

const _source = 'https://github.com/usnistgov/ACVP-Server';

void main(List<String> arguments) {
  if (arguments.length != 2) {
    stderr.writeln(
      'Usage: dart run tool/extract_acvp_vectors.dart '
      '<json-files-dir> <commit>',
    );
    exitCode = 64;
    return;
  }
  final inputDirectory = arguments[0];
  final commit = arguments[1];

  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-KEM-keyGen-FIPS203',
    parameterSet: 'ML-KEM-1024',
    output: 'ml_kem_1024_keygen.json',
    testFields: const ['tcId', 'd', 'z', 'ek', 'dk'],
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-KEM-encapDecap-FIPS203',
    parameterSet: 'ML-KEM-1024',
    output: 'ml_kem_1024_encap_decap.json',
    groupFields: const ['function'],
    testFields: const [
      'tcId',
      'ek',
      'dk',
      'c',
      'k',
      'm',
      'testPassed',
      'reason',
    ],
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-keyGen-FIPS204',
    parameterSet: 'ML-DSA-87',
    output: 'ml_dsa_87_keygen.json',
    testFields: const ['tcId', 'seed', 'pk', 'sk'],
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-sigGen-FIPS204',
    parameterSet: 'ML-DSA-87',
    output: 'ml_dsa_87_siggen.json',
    groupFields: const ['deterministic', 'signatureInterface', 'externalMu'],
    testFields: const [
      'tcId',
      'sk',
      'message',
      'mu',
      'context',
      'rnd',
      'signature',
    ],
    keepGroup: _isPureMlDsa,
  );
  _extract(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'ML-DSA-sigVer-FIPS204',
    parameterSet: 'ML-DSA-87',
    output: 'ml_dsa_87_sigver.json',
    groupFields: const ['signatureInterface', 'externalMu'],
    testFields: const [
      'tcId',
      'pk',
      'message',
      'mu',
      'context',
      'signature',
      'testPassed',
      'reason',
    ],
    keepGroup: _isPureMlDsa,
  );
  for (final (suite, output) in const [
    ('LMS-sigVer-1.0', 'lms_sigver.json'),
    ('LMS-sigVer-SP800-208', 'lms_sigver_sp800_208.json'),
  ]) {
    _extract(
      inputDirectory: inputDirectory,
      commit: commit,
      suite: suite,
      output: output,
      groupFields: const ['lmsMode', 'lmOtsMode', 'publicKey'],
      testFields: const [
        'tcId',
        'testPassed',
        'reason',
        'message',
        'signature',
      ],
    );
  }
  _extractSha(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'SHA2-384-1.0',
    output: 'sha2_384.json',
  );
  _extractSha(
    inputDirectory: inputDirectory,
    commit: commit,
    suite: 'SHA2-512-1.0',
    output: 'sha2_512.json',
  );
}

bool _isPureMlDsa(Map<String, Object?> group) => group['preHash'] != 'preHash';

/// Extracts the SHA-2 cases this package can run.
///
/// The functional cases whose length is not a whole number of bytes are
/// dropped, because the API hashes bytes. The Monte Carlo and large data
/// cases are kept whole.
void _extractSha({
  required String inputDirectory,
  required String commit,
  required String suite,
  required String output,
}) {
  final input = File('$inputDirectory/$suite/internalProjection.json');
  final document = jsonDecode(input.readAsStringSync()) as Map<String, Object?>;
  final groups = <Map<String, Object?>>[];
  var testCount = 0;

  for (final group
      in (document['testGroups']! as List<Object?>)
          .cast<Map<String, Object?>>()) {
    final tests = (group['tests']! as List<Object?>)
        .cast<Map<String, Object?>>();
    final List<Map<String, Object?>> kept;
    switch (group['testType']) {
      case 'AFT':
        kept = [
          for (final test in tests)
            if ((test['len']! as int) % 8 == 0)
              {
                'tcId': test['tcId'],
                'msg': test['msg'],
                'len': test['len'],
                'md': test['md'],
              },
        ];
      case 'MCT':
        kept = [
          for (final test in tests)
            {
              'tcId': test['tcId'],
              'msg': test['msg'],
              'len': test['len'],
              'resultsArray': [
                for (final result
                    in (test['resultsArray']! as List<Object?>)
                        .cast<Map<String, Object?>>())
                  result['md'],
              ],
            },
        ];
      case 'LDT':
        kept = [
          for (final test in tests)
            {
              'tcId': test['tcId'],
              'md': test['md'],
              'content': (test['largeMsg']! as Map<String, Object?>)['content'],
              'fullLength':
                  (test['largeMsg']! as Map<String, Object?>)['fullLength'],
            },
        ];
      default:
        continue;
    }
    testCount += kept.length;
    groups.add({
      'tgId': group['tgId'],
      'testType': group['testType'],
      'mctVersion': group['mctVersion'],
      'tests': kept,
    });
  }

  final result = {
    'source': _source,
    'commit': commit,
    'suite': suite,
    'testGroups': groups,
  };
  File('test/vectors/$output').writeAsStringSync('${jsonEncode(result)}\n');
  stdout.writeln('$output: $testCount tests in ${groups.length} groups');
}

void _extract({
  required String inputDirectory,
  required String commit,
  required String suite,
  required String output,
  String? parameterSet,
  required List<String> testFields,
  List<String> groupFields = const [],
  bool Function(Map<String, Object?> group)? keepGroup,
}) {
  final input = File('$inputDirectory/$suite/internalProjection.json');
  final document = jsonDecode(input.readAsStringSync()) as Map<String, Object?>;
  final groups = <Map<String, Object?>>[];
  var testCount = 0;

  for (final group
      in (document['testGroups']! as List<Object?>)
          .cast<Map<String, Object?>>()) {
    if (parameterSet != null && group['parameterSet'] != parameterSet) {
      continue;
    }
    if (keepGroup != null && !keepGroup(group)) continue;
    final tests = [
      for (final test
          in (group['tests']! as List<Object?>).cast<Map<String, Object?>>())
        {
          for (final field in testFields)
            if (test.containsKey(field)) field: test[field],
        },
    ];
    testCount += tests.length;
    groups.add({
      'tgId': group['tgId'],
      for (final field in groupFields) field: group[field],
      'tests': tests,
    });
  }

  final result = {
    'source': _source,
    'commit': commit,
    'suite': suite,
    'parameterSet': parameterSet,
    'testGroups': groups,
  };
  File('test/vectors/$output').writeAsStringSync('${jsonEncode(result)}\n');
  stdout.writeln('$output: $testCount tests in ${groups.length} groups');
}
