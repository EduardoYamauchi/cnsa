import 'dart:convert';
import 'dart:io';

/// One group of ACVP test cases together with the settings its cases share.
typedef AcvpGroup = Map<String, Object?>;

/// One ACVP test case.
typedef AcvpCase = Map<String, Object?>;

/// Loads the groups of a vector file from `test/vectors/`.
///
/// Returns `null` when the file is absent. The vectors live in the source
/// repository but are left out of the published package to keep it small, so
/// the conformance tests skip themselves when run from the pub cache.
List<AcvpGroup>? loadAcvpGroups(String fileName) {
  final file = File('test/vectors/$fileName');
  if (!file.existsSync()) return null;
  final document = jsonDecode(file.readAsStringSync()) as Map<String, Object?>;
  return (document['testGroups']! as List<Object?>).cast<AcvpGroup>();
}

/// The test cases of [group].
List<AcvpCase> casesOf(AcvpGroup group) =>
    (group['tests']! as List<Object?>).cast<AcvpCase>();

/// Reason passed to `skip:` when the vector files are not present.
const String missingVectors =
    'ACVP vectors not found. Run the tests from a checkout of the repository.';

/// Loads the test groups of a Project Wycheproof file from
/// `test/vectors/wycheproof/`, or `null` when the file is absent.
List<AcvpGroup>? loadWycheproofGroups(String fileName) =>
    loadAcvpGroups('wycheproof/$fileName');

/// Reason passed to `skip:` when the Wycheproof files are not present.
const String missingWycheproofVectors =
    'Wycheproof vectors not found. '
    'Run the tests from a checkout of the repository.';

/// Loads the test groups of a NIST CAVP file from `test/vectors/cavp/`, or
/// `null` when the file is absent.
List<AcvpGroup>? loadCavpGroups(String fileName) =>
    loadAcvpGroups('cavp/$fileName');

/// Reason passed to `skip:` when the CAVP files are not present.
const String missingCavpVectors =
    'CAVP vectors not found. '
    'Run the tests from a checkout of the repository.';
