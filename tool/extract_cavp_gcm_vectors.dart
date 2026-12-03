// Extracts the AES-256-GCM vectors of the NIST Cryptographic Algorithm
// Validation Program that apply to this package.
//
// NIST publishes the GCM vectors as gcmtestvectors.zip, with one response
// file per key size and direction. This tool reads the two files for 256-bit
// keys and keeps the groups this package supports: 96-bit nonces and 128-bit
// tags. No value is edited.
//
// Usage:
//
//   dart run tool/extract_cavp_gcm_vectors.dart <gcmtestvectors-dir>
//
// where <gcmtestvectors-dir> holds the unpacked archive. The output goes to
// test/vectors/cavp/.

import 'dart:convert';
import 'dart:io';

/// The response files that are read and the files they become.
const _files = {
  'gcmEncryptExtIV256.rsp': 'aes_256_gcm_encrypt.json',
  'gcmDecrypt256.rsp': 'aes_256_gcm_decrypt.json',
};

/// The settings a group must have to be kept, in bits.
const _supported = {'Keylen': 256, 'IVlen': 96, 'Taglen': 128};

/// The names of the group settings in the output.
const _settingNames = {
  'Keylen': 'keyLen',
  'IVlen': 'ivLen',
  'PTlen': 'ptLen',
  'AADlen': 'aadLen',
  'Taglen': 'tagLen',
};

final _setting = RegExp(r'^\[(\w+) = (\d+)\]$');
final _field = RegExp(r'^(\w+) = ?([0-9a-f]*)$');

void main(List<String> arguments) {
  if (arguments.length != 1) {
    stderr.writeln(
      'Usage: dart run tool/extract_cavp_gcm_vectors.dart '
      '<gcmtestvectors-dir>',
    );
    exitCode = 64;
    return;
  }
  final outputDirectory = Directory('test/vectors/cavp')
    ..createSync(recursive: true);

  for (final MapEntry(key: input, value: output) in _files.entries) {
    final document = parseResponseFile(
      input,
      File('${arguments[0]}/$input').readAsLinesSync(),
    );
    File(
      '${outputDirectory.path}/$output',
    ).writeAsStringSync('${jsonEncode(document)}\n');
    stdout.writeln('$output: ${document['numberOfTests']} tests kept');
  }
}

/// Turns the [lines] of the response file [name] into a document with the
/// supported groups.
///
/// A response file starts with comment lines, followed by groups. A group
/// starts with its settings in brackets, and each of its cases starts with a
/// `Count` line. A case of the decryption file that must be rejected has the
/// line `FAIL` in place of its plaintext.
Map<String, Object?> parseResponseFile(String name, List<String> lines) {
  final header = <String>[];
  final groups = <Map<String, Object?>>[];
  var settings = <String, int>{};
  Map<String, Object?>? group;
  Map<String, Object?>? testCase;

  for (final rawLine in lines) {
    final line = rawLine.trim();
    if (line.isEmpty) continue;
    if (line.startsWith('#')) {
      header.add(line.substring(1).trim());
      continue;
    }

    final setting = _setting.firstMatch(line);
    if (setting != null) {
      if (setting[1] == 'Keylen') settings = {};
      settings[setting[1]!] = int.parse(setting[2]!);
      group = null;
      continue;
    }

    if (line == 'FAIL') {
      testCase!['fail'] = true;
      continue;
    }

    final field = _field.firstMatch(line);
    if (field == null) {
      throw FormatException('Unexpected line in $name', line);
    }
    if (field[1] == 'Count') {
      testCase = {'count': int.parse(field[2]!)};
      if (_isSupported(settings)) {
        group ??= _newGroup(settings, groups);
        (group['tests']! as List<Object?>).add(testCase);
      }
    } else {
      testCase![field[1]!.toLowerCase()] = field[2];
    }
  }

  return {
    'source': 'NIST CAVP, gcmtestvectors.zip',
    'file': name,
    'header': header,
    'numberOfTests': groups.fold<int>(
      0,
      (sum, group) => sum + (group['tests']! as List<Object?>).length,
    ),
    'testGroups': groups,
  };
}

bool _isSupported(Map<String, int> settings) =>
    _supported.entries.every((entry) => settings[entry.key] == entry.value);

/// Adds a group with [settings] to [groups] and returns it.
Map<String, Object?> _newGroup(
  Map<String, int> settings,
  List<Map<String, Object?>> groups,
) {
  final group = <String, Object?>{
    for (final MapEntry(:key, :value) in settings.entries)
      _settingNames[key]!: value,
    'tests': <Object?>[],
  };
  groups.add(group);
  return group;
}
