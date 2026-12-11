// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:cnsa/cnsa.dart';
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

    test('reads key files for the inventory and only for it', () {
      write('lib/session.dart', 'final pair = MlKem1024.generateKeyPair();\n');
      write(
        'keys/kem.pem',
        MlKem1024KeyCodec.publicKeyToPem(
          MlKem1024.generateKeyPair().encapsulationKey,
        ),
      );

      final plain = audit([project.path]);
      expect(plain.exitCode, 0);
      expect(plain.stdout, contains('in 1 file.'));

      final result = audit(['--inventory', project.path]);
      expect(result.exitCode, 0);
      expect(
        result.stdout,
        contains('ML-KEM-1024  2 places  part of CNSA 2.0'),
      );
      expect(result.stdout, contains('keys/kem.pem:1:1  public key'));
      expect(result.stdout, isNot(contains('BEGIN')));
    });

    test('reads OpenSSH files by name, with no rule to name', () {
      // An Ed25519 key blob: the type and 32 bytes (RFC 8709).
      final blob = [
        0, 0, 0, 11, ...ascii.encode('ssh-ed25519'), //
        0, 0, 0, 32, ...List.filled(32, 7),
      ];
      write(
        'deploy/authorized_keys',
        'no-pty ssh-ed25519 ${base64.encode(blob)} ci@example\n',
      );

      final result = audit(['--inventory', project.path]);
      expect(result.exitCode, 0);
      expect(result.stdout, contains('  Ed25519  1 place  outside CNSA 2.0\n'));
      expect(result.stdout, contains('deploy/authorized_keys:1:8  public key'));
    });

    test('reads the algorithms of OpenSSH configuration files', () {
      write(
        'etc/ssh/sshd_config',
        'KexAlgorithms mlkem1024nistp384-sha384,curve25519-sha256\n'
            'HostKeyAlgorithms ssh-ed25519\n',
      );
      write(
        'etc/ssh/sshd_config.d/10-legacy.conf',
        'KexAlgorithms +ecdh-sha2-nistp256\n',
      );

      final plain = audit([project.path]);
      expect(plain.exitCode, 0);
      expect(plain.stdout, contains('in 0 files.'));

      final result = audit(['--inventory', project.path]);
      expect(result.exitCode, 0);
      expect(
        result.stdout,
        contains('  ML-KEM-1024  1 place  part of CNSA 2.0\n'),
      );
      expect(result.stdout, contains('  P-384  1 place  outside CNSA 2.0\n'));
      expect(
        result.stdout,
        contains(
          'etc/ssh/sshd_config.d/10-legacy.conf:1:16  ecdh-sha2-nistp256',
        ),
      );
      expect(result.stdout, contains('etc/ssh/sshd_config:2:19  ssh-ed25519'));
    });

    test('reads the groups and signature schemes of TLS servers', () {
      write(
        'etc/nginx/nginx.conf',
        'http {\n'
            '  ssl_ecdh_curve SecP384r1MLKEM1024:X25519;\n'
            '}\n',
      );
      write(
        'etc/haproxy/haproxy.cfg',
        'global\n  ssl-default-bind-sigalgs mldsa87\n',
      );

      final plain = audit([project.path]);
      expect(plain.exitCode, 0);
      expect(plain.stdout, contains('in 0 files.'));

      final result = audit(['--inventory', project.path]);
      expect(result.exitCode, 0);
      expect(
        result.stdout,
        contains('  ML-KEM-1024  1 place  part of CNSA 2.0\n'),
      );
      expect(result.stdout, contains('  X25519  1 place  outside CNSA 2.0\n'));
      expect(
        result.stdout,
        contains('etc/nginx/nginx.conf:2:18  SecP384r1MLKEM1024'),
      );
      expect(result.stdout, contains('etc/haproxy/haproxy.cfg:2:28  mldsa87'));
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

    test('reads the dependencies of pubspec.yaml', () {
      write('lib/modern.dart', 'final digest = Sha384.hash(bytes);\n');
      write(
        'pubspec.yaml',
        'name: app\ndependencies:\n  crypto: any\n  cnsa: any\n',
      );

      final notesOnly = audit([project.path]);
      expect(notesOnly.exitCode, 0);
      expect(
        notesOnly.stdout,
        contains('pubspec.yaml:3:3  note  dependency-crypto'),
      );
      expect(
        notesOnly.stdout,
        contains('0 errors and 0 warnings, 1 note in 2 files.'),
      );
      expect(audit(['--fail-on=note', project.path]).exitCode, 1);

      write('packages/core/pubspec.yaml', 'dependencies:\n  x25519: any\n');
      final withWarning = audit([project.path]);
      expect(withWarning.exitCode, 1);
      expect(
        withWarning.stdout,
        contains(
          'packages/core/pubspec.yaml:2:3  warning  dependency-outside-suite',
        ),
      );

      final singleFile = audit(['${project.path}/pubspec.yaml']);
      expect(singleFile.stdout, contains('1 note in 1 file.'));
    });

    test('adds the inventory on request', () {
      write(
        'lib/legacy.dart',
        'final a = X25519();\n'
            'final k = MlKem1024.generateKeyPair();\n',
      );
      write('pubspec.yaml', 'dependencies:\n  ed25519_edwards: any\n');

      final plain = audit([project.path]);
      expect(plain.exitCode, 1);
      expect(plain.stdout, isNot(contains('Inventory')));

      final text = audit(['--inventory', project.path]);
      expect(text.exitCode, 1);
      expect(text.stdout, contains('Inventory of public-key algorithms'));
      expect(
        text.stdout,
        contains('  ML-KEM-1024  1 place  part of CNSA 2.0\n'),
      );
      expect(
        text.stdout,
        contains(
          '  X25519  1 place  outside CNSA 2.0 (curve25519, other-curve)',
        ),
      );
      expect(
        text.stdout,
        contains(
          '  Ed25519  1 place  outside CNSA 2.0 (dependency-outside-suite)',
        ),
      );
      expect(text.stdout, contains('0 errors and 3 warnings in 2 files.'));

      final json = audit(['--inventory', '--format=json', project.path]);
      expect(json.exitCode, 1);
      final decoded = jsonDecode(json.stdout as String) as Map<String, Object?>;
      expect(decoded['warnings'], 3);
      expect(
        [
          for (final entry in decoded['inventory']! as List<Object?>)
            (entry! as Map<String, Object?>)['algorithm'],
        ],
        ['ML-KEM-1024', 'X25519', 'Ed25519'],
      );

      final withoutInventory =
          jsonDecode(audit(['--format=json', project.path]).stdout as String)
              as Map<String, Object?>;
      expect(withoutInventory.containsKey('inventory'), isFalse);
      expect(decoded..remove('inventory'), withoutInventory);
    });

    test('prints the inventory as a CycloneDX bill of materials', () {
      write(
        'lib/legacy.dart',
        'final a = X25519();\n'
            'final k = MlKem1024.generateKeyPair();\n'
            'final d = md5;\n',
      );

      final result = audit(['--format=cyclonedx', project.path]);
      expect(result.exitCode, 1);
      final bom = jsonDecode(result.stdout as String) as Map<String, Object?>;
      expect(bom['bomFormat'], 'CycloneDX');
      expect(bom['specVersion'], '1.6');
      expect(
        bom['serialNumber'],
        matches(
          r'^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-'
          r'[0-9a-f]{12}$',
        ),
      );
      expect(
        DateTime.parse(
          (bom['metadata']! as Map<String, Object?>)['timestamp']! as String,
        ).isUtc,
        isTrue,
      );
      expect(
        [
          for (final component in bom['components']! as List<Object?>)
            (component! as Map<String, Object?>)['name'],
        ],
        ['ML-KEM-1024', 'X25519'],
      );

      final second = audit(['--format=cyclonedx', project.path]);
      expect(
        (jsonDecode(second.stdout as String)
            as Map<String, Object?>)['serialNumber'],
        isNot(bom['serialNumber']),
      );
      expect(
        audit(['--format=cyclonedx', '--fail-on=never', project.path]).exitCode,
        0,
      );
    });

    test('prints the findings as a SARIF log', () {
      write('lib/token.dart', "const alg = 'ES256';\n");

      final result = audit(['--format=sarif', project.path]);
      expect(result.exitCode, 1);
      final log = jsonDecode(result.stdout as String) as Map<String, Object?>;
      expect(log['version'], '2.1.0');
      final run = (log['runs']! as List).single as Map<String, Object?>;
      final results = run['results']! as List;
      expect([for (final r in results) (r as Map)['ruleId']], ['jose']);
    });

    test('prints help and the rule list', () {
      final help = audit(['--help']);
      expect(help.exitCode, 0);
      expect(help.stdout, contains('Usage: dart run cnsa:audit'));

      final rules = audit(['--list-rules']);
      expect(rules.exitCode, 0);
      expect(rules.stdout, contains('md5'));
      expect(rules.stdout, contains('ml-kem-level'));
      expect(rules.stdout, contains('dependency-outside-suite'));
      for (final id in const [
        'eddsa',
        'other-curve',
        'rsa-short-key',
        'dh-short-group',
        'dsa',
        'pairing',
      ]) {
        expect(
          rules.stdout,
          contains(RegExp('^$id +warning ', multiLine: true)),
        );
      }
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
