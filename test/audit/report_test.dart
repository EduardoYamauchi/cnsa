// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';

import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/options.dart';
import 'package:cnsa/src/audit/pubspec.dart';
import 'package:cnsa/src/audit/report.dart';
import 'package:cnsa/src/audit/rules.dart';
import 'package:cnsa/src/audit/scanner.dart';
import 'package:test/test.dart';

AuditReport _reportFor(String source, {int filesScanned = 1}) => AuditReport(
  findings: scanSource('lib/a.dart', source),
  filesScanned: filesScanned,
);

AuditReport _inventoryReportFor(String source, {int filesScanned = 1}) {
  final findings = scanSource('lib/a.dart', source);
  return AuditReport(
    findings: findings,
    filesScanned: filesScanned,
    inventory: buildInventory(
      findings,
      sightings: scanForInventory('lib/a.dart', source),
    ),
  );
}

void main() {
  group('AuditReport', () {
    test('counts findings by severity', () {
      final report = _reportFor('final a = md5; final b = sha256;');
      expect(report.errorCount, 1);
      expect(report.warningCount, 1);
    });

    test('prints one line per finding and a summary', () {
      final report = _reportFor('final a = md5;\nfinal b = sha256;\n');
      expect(
        report.toText(),
        'lib/a.dart:1:11  error  md5  MD5 is broken. '
        'Use SHA-384 or SHA-512.\n'
        'lib/a.dart:2:11  warning  sha2-short  SHA-224, SHA-256 and the '
        'truncated SHA-512 variants are not part of CNSA 2.0. '
        'Use SHA-384 or SHA-512.\n'
        '\n'
        '1 error and 1 warning in 1 file.',
      );
    });

    test('uses plurals in the summary', () {
      final report = _reportFor(
        'final a = md5; final b = sha1;\nfinal c = rsa; final d = ecdh;',
        filesScanned: 12,
      );
      expect(report.toText(), endsWith('2 errors and 2 warnings in 12 files.'));
    });

    test('says so when there is nothing to report', () {
      expect(
        _reportFor('final d = Sha384.hash(b);', filesScanned: 3).toText(),
        'No algorithms outside CNSA 2.0 found in 3 files.',
      );
    });

    test('renders JSON that other tools can read', () {
      final report = _reportFor('final a = md5;', filesScanned: 4);
      final decoded = jsonDecode(report.toJson()) as Map<String, Object?>;
      expect(decoded.keys, [
        'schemaVersion',
        'filesScanned',
        'errors',
        'warnings',
        'notes',
        'findings',
      ]);
      expect(decoded['schemaVersion'], 1);
      expect(decoded['filesScanned'], 4);
      expect(decoded['errors'], 1);
      expect(decoded['warnings'], 0);
      expect(decoded['findings'], [
        {
          'file': 'lib/a.dart',
          'line': 1,
          'column': 11,
          'rule': 'md5',
          'severity': 'error',
          'match': 'md5',
          'problem': 'MD5 is broken.',
          'advice': 'Use SHA-384 or SHA-512.',
        },
      ]);
    });

    test('fails according to the threshold', () {
      final clean = _reportFor('final d = Sha384.hash(b);');
      final warningsOnly = _reportFor('final d = sha256;');
      final withError = _reportFor('final d = md5;');

      expect(clean.failsAt(AuditSeverity.warning), isFalse);
      expect(warningsOnly.failsAt(AuditSeverity.warning), isTrue);
      expect(warningsOnly.failsAt(AuditSeverity.error), isFalse);
      expect(withError.failsAt(AuditSeverity.error), isTrue);
      expect(withError.failsAt(null), isFalse);
    });

    test('counts notes apart and only fails on them when asked', () {
      final report = AuditReport(
        findings: scanPubspec(
          'pubspec.yaml',
          'dependencies:\n  crypto: any\n  hashlib: any\n',
        ),
        filesScanned: 1,
      );
      expect(report.noteCount, 2);
      expect(report.warningCount, 0);
      expect(
        report.toText(),
        endsWith('0 errors and 0 warnings, 2 notes in 1 file.'),
      );
      expect((jsonDecode(report.toJson()) as Map<String, Object?>)['notes'], 2);
      expect(report.failsAt(AuditSeverity.warning), isFalse);
      expect(report.failsAt(AuditSeverity.error), isFalse);
      expect(report.failsAt(AuditSeverity.note), isTrue);
    });

    test('uses the singular for one note', () {
      final report = AuditReport(
        findings: [
          ...scanSource('lib/a.dart', 'final d = sha256;'),
          ...scanPubspec('pubspec.yaml', 'dependencies:\n  crypto: any\n'),
        ],
        filesScanned: 2,
      );
      expect(
        report.toText(),
        endsWith('0 errors and 1 warning, 1 note in 2 files.'),
      );
    });
  });

  group('AuditReport with an inventory', () {
    const source =
        'final a = X25519();\n'
        'final b = Ed25519(); final c = X25519();\n'
        'final k = MlKem1024.generateKeyPair();\n'
        'final r = RSAKeyGenerator();\n'
        'final d = md5;\n';

    test('prints the inventory between the findings and the summary', () {
      final withInventory = _inventoryReportFor(source).toText();
      final without = _reportFor(source).toText();
      const summary = '1 error and 7 warnings in 1 file.';
      expect(without, endsWith('\n\n$summary'));

      final findings = without.substring(0, without.length - summary.length);
      expect(
        withInventory,
        '$findings'
        'Inventory of public-key algorithms\n'
        '\n'
        'Key establishment\n'
        '  ML-KEM-1024  1 place  part of CNSA 2.0\n'
        '    lib/a.dart:3:11  MlKem1024\n'
        '  X25519  2 places  outside CNSA 2.0 (curve25519, other-curve)\n'
        '    lib/a.dart:1:11  X25519\n'
        '    lib/a.dart:2:32  X25519\n'
        '\n'
        'Signatures\n'
        '  Ed25519  1 place  outside CNSA 2.0 (curve25519, eddsa)\n'
        '    lib/a.dart:2:11  Ed25519\n'
        '\n'
        'Use not visible in the name\n'
        '  RSA  1 place  outside CNSA 2.0 (rsa)\n'
        '    lib/a.dart:4:11  RSA\n'
        '\n'
        '$summary',
      );
    });

    test('says so when the files name no public-key algorithm', () {
      expect(
        _inventoryReportFor('final d = Sha384.hash(b);').toText(),
        'Inventory of public-key algorithms\n'
        '\n'
        'No public-key algorithm is named in the files.\n'
        '\n'
        'No algorithms outside CNSA 2.0 found in 1 file.',
      );
    });

    test('lists a project that only uses the suite without findings', () {
      final report = _inventoryReportFor('final s = MlDsa87.sign(k, m);');
      expect(report.failsAt(AuditSeverity.note), isFalse);
      expect(
        report.toText(),
        'Inventory of public-key algorithms\n'
        '\n'
        'Signatures\n'
        '  ML-DSA-87  1 place  part of CNSA 2.0\n'
        '    lib/a.dart:1:11  MlDsa87\n'
        '\n'
        'No algorithms outside CNSA 2.0 found in 1 file.',
      );
    });

    test('adds one field to the JSON report and changes no other', () {
      final without =
          jsonDecode(_reportFor(source).toJson()) as Map<String, Object?>;
      final withInventory =
          jsonDecode(_inventoryReportFor(source).toJson())
              as Map<String, Object?>;

      expect(withInventory.keys, [...without.keys, 'inventory']);
      expect(withInventory['schemaVersion'], 1);
      expect({...withInventory}..remove('inventory'), without);

      expect(withInventory['inventory'], [
        {
          'algorithm': 'ML-KEM-1024',
          'use': 'key-establishment',
          'inCnsa2': true,
          'rules': <String>[],
          'count': 1,
          'locations': [
            {
              'file': 'lib/a.dart',
              'line': 3,
              'column': 11,
              'match': 'MlKem1024',
            },
          ],
        },
        {
          'algorithm': 'X25519',
          'use': 'key-establishment',
          'inCnsa2': false,
          'rules': ['curve25519', 'other-curve'],
          'count': 2,
          'locations': [
            {'file': 'lib/a.dart', 'line': 1, 'column': 11, 'match': 'X25519'},
            {'file': 'lib/a.dart', 'line': 2, 'column': 32, 'match': 'X25519'},
          ],
        },
        {
          'algorithm': 'Ed25519',
          'use': 'signature',
          'inCnsa2': false,
          'rules': ['curve25519', 'eddsa'],
          'count': 1,
          'locations': [
            {'file': 'lib/a.dart', 'line': 2, 'column': 11, 'match': 'Ed25519'},
          ],
        },
        {
          'algorithm': 'RSA',
          'use': 'unspecified',
          'inCnsa2': false,
          'rules': ['rsa'],
          'count': 1,
          'locations': [
            {'file': 'lib/a.dart', 'line': 4, 'column': 11, 'match': 'RSA'},
          ],
        },
      ]);
    });

    test('renders an empty inventory as an empty list', () {
      final decoded =
          jsonDecode(_inventoryReportFor('final d = md5;').toJson())
              as Map<String, Object?>;
      expect(decoded['inventory'], isEmpty);
    });

    test('does not change what makes the audit fail', () {
      final report = _inventoryReportFor(source);
      expect(report.errorCount, 1);
      expect(report.warningCount, 7);
      expect(report.failsAt(AuditSeverity.error), isTrue);
    });
  });

  group('the JSON of version 1.0.0', () {
    // What a script written for 1.0.0 reads. These tests fail if a field
    // is renamed, removed, reordered or changes its type.
    test('keeps the fields of the report and of a finding', () {
      final decoded =
          jsonDecode(
                _reportFor(
                  'final a = md5;\nfinal b = Ed25519();\n',
                  filesScanned: 2,
                ).toJson(),
              )
              as Map<String, Object?>;
      expect(decoded.keys, [
        'schemaVersion',
        'filesScanned',
        'errors',
        'warnings',
        'notes',
        'findings',
      ]);
      expect(decoded['schemaVersion'], 1);
      expect(AuditReport.jsonSchemaVersion, 1);
      for (final finding in decoded['findings']! as List<Object?>) {
        expect((finding! as Map<String, Object?>).keys, [
          'file',
          'line',
          'column',
          'rule',
          'severity',
          'match',
          'problem',
          'advice',
        ]);
      }
    });

    test('keeps the finding of an older rule next to a new one', () {
      final findings =
          (jsonDecode(_reportFor('final b = Ed25519();').toJson())
                  as Map<String, Object?>)['findings']!
              as List<Object?>;
      expect(findings.first, {
        'file': 'lib/a.dart',
        'line': 1,
        'column': 11,
        'rule': 'curve25519',
        'severity': 'warning',
        'match': 'Ed25519',
        'problem':
            'Curve25519 and Curve448 algorithms are not quantum-resistant '
            'and are not part of CNSA 2.0.',
        'advice':
            'Use ML-KEM-1024 for key establishment and ML-DSA-87 for '
            'signatures.',
      });
      expect((findings.last! as Map<String, Object?>)['rule'], 'eddsa');
    });

    test('has no inventory unless one is asked for', () {
      expect(_reportFor('final b = Ed25519();').inventory, isNull);
      expect(
        _reportFor('final b = Ed25519();').toJson(),
        isNot(contains('"inventory"')),
      );
      expect(
        _reportFor('final b = Ed25519();').toText(),
        isNot(contains('Inventory')),
      );
    });
  });

  group('AuditOptions', () {
    test('defaults to the current directory, text and failing on warnings', () {
      final options = AuditOptions.parse(const []);
      expect(options.paths, ['.']);
      expect(options.format, AuditFormat.text);
      expect(options.failOn, AuditSeverity.warning);
      expect(options.showHelp, isFalse);
      expect(options.listRules, isFalse);
      expect(options.inventory, isFalse);
      expect(const AuditOptions().inventory, isFalse);
    });

    test('collects paths', () {
      expect(AuditOptions.parse(const ['lib', 'bin']).paths, ['lib', 'bin']);
    });

    test('parses every option', () {
      expect(
        AuditOptions.parse(const ['--format=json']).format,
        AuditFormat.json,
      );
      expect(
        AuditOptions.parse(const ['--format=json', '--format=text']).format,
        AuditFormat.text,
      );
      expect(
        AuditOptions.parse(const ['--format=cyclonedx']).format,
        AuditFormat.cyclonedx,
      );
      expect(
        AuditOptions.parse(const ['--fail-on=error']).failOn,
        AuditSeverity.error,
      );
      expect(
        AuditOptions.parse(const ['--fail-on=warning']).failOn,
        AuditSeverity.warning,
      );
      expect(
        AuditOptions.parse(const ['--fail-on=note']).failOn,
        AuditSeverity.note,
      );
      expect(AuditOptions.parse(const ['--fail-on=never']).failOn, isNull);
      expect(AuditOptions.parse(const ['--help']).showHelp, isTrue);
      expect(AuditOptions.parse(const ['-h']).showHelp, isTrue);
      expect(AuditOptions.parse(const ['--list-rules']).listRules, isTrue);
      expect(AuditOptions.parse(const ['--inventory']).inventory, isTrue);
      expect(
        AuditOptions.parse(const ['--inventory', '--format=json', 'lib']),
        isA<AuditOptions>()
            .having((o) => o.inventory, 'inventory', isTrue)
            .having((o) => o.format, 'format', AuditFormat.json)
            .having((o) => o.paths, 'paths', ['lib']),
      );
    });

    test('rejects unknown options', () {
      expect(
        () => AuditOptions.parse(const ['--format=xml']),
        throwsA(
          isA<FormatException>().having(
            (error) => error.message,
            'message',
            'Unknown option: --format=xml',
          ),
        ),
      );
    });

    test('documents itself', () {
      expect(AuditOptions.usage, contains('dart run cnsa:audit'));
      expect(AuditOptions.usage, contains('--inventory'));
      expect(AuditOptions.usage, contains('cyclonedx'));
      final description = AuditOptions.describeRules();
      for (final rule in cnsaAuditRules) {
        expect(description, contains(rule.id));
      }
    });
  });
}
