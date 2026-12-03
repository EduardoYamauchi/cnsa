// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'package:cnsa/src/audit/rules.dart';
import 'package:cnsa/src/audit/scanner.dart';
import 'package:test/test.dart';

List<String> _ruleIds(String source) => [
  for (final finding in scanSource('sample.dart', source)) finding.rule.id,
];

void main() {
  group('rules report algorithms outside CNSA 2.0', () {
    const samples = <String, List<String>>{
      // Broken or deprecated
      'final d = md5.convert(bytes);': ['md5'],
      'final mac = Hmac(sha1, key);': ['sha1'],
      "Digest('SHA-1');": ['sha1'],
      'final e = DESedeEngine();': ['des'],
      "Cipher('DES/CBC/PKCS7');": ['des'],
      "const name = '3DES';": ['des'],
      'final r = RC4Engine();': ['rc4'],
      'final r = Rc4();': ['rc4'],

      // Below CNSA 2.0 strength
      'final d = sha256.convert(bytes);': ['sha2-short'],
      'final h = Hmac.sha256();': ['sha2-short'],
      'final d = SHA256Digest();': ['sha2-short'],
      'final d = sha224.convert(b);': ['sha2-short'],
      'final d = sha512256.convert(b);': ['sha2-short'],
      'final c = AesGcm.with128bits();': ['aes-short-key'],
      'final c = AesCbc.with192bits(macAlgorithm: m);': ['aes-short-key'],
      "const name = 'aes-128-gcm';": ['aes-short-key'],
      'final c = Chacha20.poly1305Aead();': ['other-cipher', 'other-cipher'],
      'final c = BlowfishEngine();': ['other-cipher'],

      // Quantum-vulnerable
      'final g = RSAKeyGenerator();': ['rsa'],
      'final s = RsaPss(hash);': ['rsa'],
      'final k = parseRsaKey(pem);': ['rsa'],
      'final rsa = load();': ['rsa'],
      'final a = Ecdsa.p256(Sha256());': [
        'ecdsa',
        'elliptic-curve',
        'sha2-short',
      ],
      'final a = Ecdh.p384(length: 48);': ['ecdh', 'elliptic-curve'],
      "const curve = 'secp256k1';": ['elliptic-curve'],
      "const curve = 'P-521';": ['elliptic-curve'],
      'final a = X25519();': ['curve25519'],
      'final a = Ed25519();': ['curve25519'],
      'final dh = DiffieHellman(group);': ['diffie-hellman'],
      "const group = 'ffdhe3072';": ['diffie-hellman'],

      // Post-quantum, wrong choice
      'final k = MlKem768.generate();': ['ml-kem-level'],
      "const alg = 'ML-KEM-512';": ['ml-kem-level'],
      'final s = MlDsa65.sign(key, m);': ['ml-dsa-level'],
      "const alg = 'ML-DSA-44';": ['ml-dsa-level'],
      "const digest = 'sha256'; // not an LMS parameter set": ['sha2-short'],
      'final k = Kyber1024();': ['pre-standard-pqc'],
      'final s = Dilithium5();': ['pre-standard-pqc'],
      'final s = SlhDsa.shake256f();': ['other-pqc'],
      "const alg = 'falcon-512';": ['other-pqc'],
    };

    for (final MapEntry(key: source, value: expected) in samples.entries) {
      test(source, () => expect(_ruleIds(source), expected));
    }
  });

  group('rules accept the CNSA 2.0 suite and ordinary code', () {
    const samples = [
      'final d = Sha384.hash(bytes);',
      'final d = sha512.convert(bytes);',
      "const name = 'SHA-512';",
      'final c = Aes256Gcm(key);',
      'final c = AesGcm.with256bits();',
      "const name = 'AES-256-GCM';",
      'final k = MlKem1024.generateKeyPair();',
      "const alg = 'ML-KEM-1024';",
      'final s = MlDsa87.sign(key, message);',
      "const alg = 'ML-DSA-87';",
      'final ok = Lms.verify(publicKey, message, signature);',
      "const parameters = 'LMS_SHA256_M24_H10';",
      'const oneTime = lmotsSha256N24W8; const tree = LM_SHA256_M32_H5;',
      // Words that merely contain an algorithm name
      'final description = universal.parsable;',
      'const DESCRIPTION = 1;',
      'final cursor = Corsair();',
      'final shape = Sha(1024);',
      'final p2560 = 1; final up256x = 2;',
      'final address = lookup(256);',
    ];

    for (final source in samples) {
      test(source, () => expect(_ruleIds(source), isEmpty));
    }
  });

  group('scanSource', () {
    test('reports the position and the matched text', () {
      final findings = scanSource(
        'lib/login.dart',
        'void main() {\n  final d = md5.convert(bytes);\n}\n',
      );
      expect(findings, hasLength(1));
      final finding = findings.single;
      expect(finding.path, 'lib/login.dart');
      expect(finding.line, 2);
      expect(finding.column, 13);
      expect(finding.match, 'md5');
      expect(finding.rule.severity, AuditSeverity.error);
    });

    test('orders findings by line, then by column', () {
      final findings = scanSource(
        'a.dart',
        'final a = Ecdsa.p256(Sha256());\nfinal b = md5;\n',
      );
      expect(
        [for (final f in findings) (f.line, f.column, f.rule.id)],
        [
          (1, 11, 'ecdsa'),
          (1, 17, 'elliptic-curve'),
          (1, 22, 'sha2-short'),
          (2, 11, 'md5'),
        ],
      );
    });

    test('skips comments', () {
      expect(_ruleIds('// We used to call md5 here.'), isEmpty);
      expect(_ruleIds('/// Unlike SHA-256, this is approved.'), isEmpty);
      expect(_ruleIds('final d = Sha384.hash(b); // not sha1'), isEmpty);
    });

    test('checks string literals, including ones with slashes', () {
      expect(_ruleIds("final u = 'https://example.com/md5';"), ['md5']);
      expect(_ruleIds('final u = "a//b"; final d = sha1;'), ['sha1']);
      expect(_ruleIds(r"final s = 'it\'s // fine'; final d = md5;"), ['md5']);
    });

    test('honours an ignore comment on the same line', () {
      expect(_ruleIds('final d = md5; // cnsa-audit: ignore'), isEmpty);
    });

    test('honours an ignore comment on the line above', () {
      const source =
          '// Legacy checksum. cnsa-audit: ignore\n'
          'final d = md5;\n'
          'final e = sha1;\n';
      expect(_ruleIds(source), ['sha1']);
    });

    test('honours a file-level ignore', () {
      const source = '// cnsa-audit: ignore-file\nfinal d = md5;\n';
      expect(_ruleIds(source), isEmpty);
    });

    test('accepts a custom rule list', () {
      final onlyMd5 = [cnsaAuditRules.firstWhere((rule) => rule.id == 'md5')];
      final findings = scanSource(
        'a.dart',
        'final a = md5; final b = sha1;',
        rules: onlyMd5,
      );
      expect([for (final f in findings) f.rule.id], ['md5']);
    });
  });

  group('rule set', () {
    test('has unique identifiers', () {
      final ids = [for (final rule in cnsaAuditRules) rule.id];
      expect(ids.toSet(), hasLength(ids.length));
    });

    test('gives every rule a problem and advice', () {
      for (final rule in cnsaAuditRules) {
        expect(rule.problem, endsWith('.'), reason: rule.id);
        expect(rule.advice, endsWith('.'), reason: rule.id);
      }
    });

    test('cannot be modified', () {
      expect(cnsaAuditRules.clear, throwsUnsupportedError);
    });
  });
}
