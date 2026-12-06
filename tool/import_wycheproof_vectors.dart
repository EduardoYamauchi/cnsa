// Imports the Project Wycheproof test vectors that apply to this package.
//
// Wycheproof collects inputs that have broken real implementations: edge
// cases, malformed encodings and known attacks. This tool copies the files
// for ML-KEM-1024, ML-DSA-87, HMAC and HKDF unchanged and keeps, from the AES-GCM file,
// only the groups this package supports: 256-bit keys, 96-bit nonces and
// 128-bit tags.
//
// Usage:
//
//   dart run tool/import_wycheproof_vectors.dart <testvectors_v1-dir> <commit>
//
// where <testvectors_v1-dir> is that directory of a checkout of
// https://github.com/C2SP/wycheproof and <commit> is its commit hash. The
// output goes to test/vectors/wycheproof/.

import 'dart:convert';
import 'dart:io';

const _copied = [
  'mlkem_1024_test.json',
  'mlkem_1024_encaps_test.json',
  'mlkem_1024_keygen_seed_test.json',
  'mlkem_1024_semi_expanded_decaps_test.json',
  'mldsa_87_sign_seed_test.json',
  'mldsa_87_sign_noseed_test.json',
  'mldsa_87_verify_test.json',
  'hmac_sha384_test.json',
  'hmac_sha512_test.json',
  'hkdf_sha384_test.json',
  'hkdf_sha512_test.json',
];

void main(List<String> arguments) {
  if (arguments.length != 2) {
    stderr.writeln(
      'Usage: dart run tool/import_wycheproof_vectors.dart '
      '<testvectors_v1-dir> <commit>',
    );
    exitCode = 64;
    return;
  }
  final inputDirectory = arguments[0];
  final commit = arguments[1];
  final outputDirectory = Directory('test/vectors/wycheproof')
    ..createSync(recursive: true);

  for (final name in _copied) {
    File('$inputDirectory/$name').copySync('${outputDirectory.path}/$name');
    stdout.writeln('$name: copied');
  }

  final document =
      jsonDecode(File('$inputDirectory/aes_gcm_test.json').readAsStringSync())
          as Map<String, Object?>;
  final groups = [
    for (final group
        in (document['testGroups']! as List<Object?>)
            .cast<Map<String, Object?>>())
      if (group['keySize'] == 256 &&
          group['ivSize'] == 96 &&
          group['tagSize'] == 128)
        group,
  ];
  final testCount = groups.fold<int>(
    0,
    (sum, group) => sum + (group['tests']! as List<Object?>).length,
  );
  final subset = {
    ...document,
    'numberOfTests': testCount,
    'testGroups': groups,
  };
  File(
    '${outputDirectory.path}/aes_256_gcm_test.json',
  ).writeAsStringSync('${jsonEncode(subset)}\n');
  stdout.writeln('aes_256_gcm_test.json: $testCount tests kept');

  File('${outputDirectory.path}/COMMIT').writeAsStringSync('$commit\n');
}
