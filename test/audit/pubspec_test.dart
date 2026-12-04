// The samples below name the packages the audit looks for.
// cnsa-audit: ignore-file

import 'package:cnsa/src/audit/pubspec.dart';
import 'package:cnsa/src/audit/rules.dart';
import 'package:test/test.dart';

List<String> _found(String content) => [
  for (final finding in scanPubspec('pubspec.yaml', content))
    '${finding.match}:${finding.rule.id}',
];

void main() {
  group('scanPubspec', () {
    test('reports cryptography packages among the dependencies', () {
      const content = '''
name: app
dependencies:
  flutter:
    sdk: flutter
  crypto: ^3.0.0
  cnsa: ^0.2.0
  x25519:
    git:
      url: https://example.com/x25519.git
  "fast_rsa": 3.8.6
''';
      expect(_found(content), [
        'crypto:dependency-crypto',
        'x25519:dependency-outside-suite',
        'fast_rsa:dependency-outside-suite',
      ]);
    });

    test('reports the position of the package name', () {
      final finding = scanPubspec(
        'app/pubspec.yaml',
        'dependencies:\n  http: any\n  pointycastle: any\n',
      ).single;
      expect(finding.path, 'app/pubspec.yaml');
      expect(finding.line, 3);
      expect(finding.column, 3);
      expect(finding.match, 'pointycastle');
      expect(finding.rule.severity, AuditSeverity.note);
    });

    test('reports packages built around classical public-key algorithms', () {
      const content = '''
dependencies:
  ed25519: any
  ed25519_dart: any
  ed25519_hd_key: any
  curve25519: any
  tweetnacl: any
  secp256r1: any
  rsa: any
  rsa_util: any
  diffie_hellman: any
  dh: any
  bls_dart: any
  bls_signatures_ffi: any
''';
      expect(_found(content), [
        for (final name in const [
          'ed25519',
          'ed25519_dart',
          'ed25519_hd_key',
          'curve25519',
          'tweetnacl',
          'secp256r1',
          'rsa',
          'rsa_util',
          'diffie_hellman',
          'dh',
          'bls_dart',
          'bls_signatures_ffi',
        ])
          '$name:dependency-outside-suite',
      ]);
    });

    test('notes general packages that sign and exchange keys', () {
      const content = '''
dependencies:
  crypton: any
  dart_jsonwebtoken: any
  dartssh2: any
  jose: any
  ninja: any
''';
      expect(_found(content), [
        for (final name in const [
          'crypton',
          'dart_jsonwebtoken',
          'dartssh2',
          'jose',
          'ninja',
        ])
          '$name:dependency-crypto',
      ]);
    });

    test('leaves packages alone whose names only look like an algorithm', () {
      const content = '''
dependencies:
  dart_dsa: any
  dsa_visualizer: any
  rsa_helper: any
  my_ed25519: any
  bls: any
  pairing: any
  dhcp: any
''';
      expect(_found(content), isEmpty);
    });

    test('reads dependency overrides', () {
      expect(_found('dependency_overrides:\n  ecdsa: 0.2.0\n'), [
        'ecdsa:dependency-outside-suite',
      ]);
    });

    test('skips development dependencies and other sections', () {
      const content = '''
name: crypto
dev_dependencies:
  crypto: any
executables:
  rc4: main
''';
      expect(_found(content), isEmpty);
    });

    test('only looks at package names, not at what describes them', () {
      const content = '''
dependencies:
  storage:
    hosted:
      name: storage
      url: https://example.com
    crypto: any
  sodium_helper: any
''';
      expect(_found(content), isEmpty);
    });

    test('reads a section written on one line', () {
      expect(_found('dependencies: {http: any, "sodium": ^4.0.0, rc4: any}'), [
        'sodium:dependency-crypto',
        'rc4:dependency-outside-suite',
      ]);
    });

    test('stops at the next section', () {
      const content = '''
dependencies:
  http: any
flutter:
  crypto: true
''';
      expect(_found(content), isEmpty);
    });

    test('skips comments and keeps the fragment of a URL', () {
      const content = '''
dependencies:
  # crypto: any
  http: any # replaces rc4
  ecdsa:
    git: https://example.com/repo.git#main
''';
      expect(_found(content), ['ecdsa:dependency-outside-suite']);
    });

    test('honours ignore comments', () {
      const content = '''
dependencies:
  crypto: any # cnsa-audit: ignore
  # cnsa-audit: ignore
  ecdsa: any
  rc4: any
''';
      expect(_found(content), ['rc4:dependency-outside-suite']);
      expect(
        _found('# cnsa-audit: ignore-file\ndependencies:\n  rc4: any\n'),
        isEmpty,
      );
      expect(
        _found('dependencies: {rc4: any} # cnsa-audit: ignore\n'),
        isEmpty,
      );
    });

    test('accepts a custom rule list', () {
      final rule = AuditRule(
        id: 'no-http',
        severity: AuditSeverity.warning,
        pattern: r'^http$',
        problem: 'No HTTP.',
        advice: 'Use something else.',
      );
      final findings = scanPubspec(
        'pubspec.yaml',
        'dependencies:\n  http: any\n  crypto: any\n',
        rules: [rule],
      );
      expect(findings.single.rule, same(rule));
    });
  });

  group('dependency rule set', () {
    test('has identifiers that differ from the source rules', () {
      final ids = [
        for (final rule in [...cnsaAuditRules, ...cnsaDependencyRules]) rule.id,
      ];
      expect(ids.toSet(), hasLength(ids.length));
    });

    test('does not report this package', () {
      expect(_found('dependencies:\n  cnsa: any\n'), isEmpty);
    });

    test('cannot be modified', () {
      expect(cnsaDependencyRules.clear, throwsUnsupportedError);
    });
  });
}
