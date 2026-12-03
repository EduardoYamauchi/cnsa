// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';

void main() {
  late Directory project;

  void write(String relativePath, String content) {
    File('${project.path}/$relativePath')
      ..createSync(recursive: true)
      ..writeAsStringSync(content);
  }

  ProcessResult audit(List<String> arguments) => Process.runSync(
    Platform.resolvedExecutable,
    ['run', 'bin/audit.dart', ...arguments],
  );

  setUp(() {
    project = Directory.systemTemp.createTempSync('cnsa_audit_');
  });

  tearDown(() {
    project.deleteSync(recursive: true);
  });

  group('dart run cnsa:audit', () {
    test('exits with 1 and lists what it found', () {
      write('lib/legacy.dart', 'final digest = md5.convert(bytes);\n');
      write('lib/modern.dart', 'final digest = Sha384.hash(bytes);\n');

      final result = audit([project.path]);
      expect(result.exitCode, 1);
      expect(result.stdout, contains('lib/legacy.dart:1:16  error  md5'));
      expect(result.stdout, contains('1 error and 0 warnings in 2 files.'));
    });

    test('exits with 0 on a clean project', () {
      write('lib/modern.dart', 'final digest = Sha384.hash(bytes);\n');

      final result = audit([project.path]);
      expect(result.exitCode, 0);
      expect(
        result.stdout,
        contains('No algorithms outside CNSA 2.0 found in 1 file.'),
      );
    });

    test('skips hidden directories, build output and other file types', () {
      write('.dart_tool/cache.dart', 'final d = md5;\n');
      write('build/out.dart', 'final d = md5;\n');
      write('notes.txt', 'md5\n');
      write('lib/modern.dart', 'final digest = Sha384.hash(bytes);\n');

      final result = audit([project.path]);
      expect(result.exitCode, 0);
      expect(result.stdout, contains('in 1 file.'));
    });

    test('accepts a single file', () {
      write('lib/legacy.dart', 'final digest = sha1.convert(bytes);\n');

      final result = audit(['${project.path}/lib/legacy.dart']);
      expect(result.exitCode, 1);
      expect(result.stdout, contains('sha1'));
    });

    test('prints JSON on request', () {
      write('lib/legacy.dart', 'final key = RSAKeyGenerator();\n');

      final result = audit(['--format=json', project.path]);
      final decoded =
          jsonDecode(result.stdout as String) as Map<String, Object?>;
      expect(decoded['warnings'], 1);
      expect(
        ((decoded['findings']! as List<Object?>).single!
            as Map<String, Object?>)['rule'],
        'rsa',
      );
    });

    test('can be told what counts as a failure', () {
      write('lib/legacy.dart', 'final digest = sha256.convert(bytes);\n');

      expect(audit([project.path]).exitCode, 1);
      expect(audit(['--fail-on=error', project.path]).exitCode, 0);
      expect(audit(['--fail-on=never', project.path]).exitCode, 0);
    });

    test('prints help and the rule list', () {
      final help = audit(['--help']);
      expect(help.exitCode, 0);
      expect(help.stdout, contains('Usage: dart run cnsa:audit'));

      final rules = audit(['--list-rules']);
      expect(rules.exitCode, 0);
      expect(rules.stdout, contains('md5'));
      expect(rules.stdout, contains('ml-kem-level'));
    });

    test('exits with 64 on bad arguments', () {
      final unknownOption = audit(['--nope']);
      expect(unknownOption.exitCode, 64);
      expect(unknownOption.stderr, contains('Unknown option: --nope'));

      final missingPath = audit(['${project.path}/does-not-exist']);
      expect(missingPath.exitCode, 64);
      expect(missingPath.stderr, contains('No such file or directory'));
    });
  });
}
