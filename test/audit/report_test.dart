// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';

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

  group('AuditOptions', () {
    test('defaults to the current directory, text and failing on warnings', () {
      final options = AuditOptions.parse(const []);
      expect(options.paths, ['.']);
      expect(options.format, AuditFormat.text);
      expect(options.failOn, AuditSeverity.warning);
      expect(options.showHelp, isFalse);
      expect(options.listRules, isFalse);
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
      final description = AuditOptions.describeRules();
      for (final rule in cnsaAuditRules) {
        expect(description, contains(rule.id));
      }
    });
  });
}
