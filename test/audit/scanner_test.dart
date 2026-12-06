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
        'other-curve',
        'sha2-short',
      ],
      'final a = Ecdh.p384(length: 48);': ['ecdh', 'elliptic-curve'],
      "const curve = 'secp256k1';": ['elliptic-curve', 'other-curve'],
      "const curve = 'P-521';": ['elliptic-curve'],
      'final a = X25519();': ['curve25519', 'other-curve'],
      'final a = Ed25519();': ['curve25519', 'eddsa'],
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

  group('rules for the classical algorithms outside CNSA 1.0', () {
    const samples = <String, List<String>>{
      // EdDSA
      "const alg = 'EdDSA';": ['eddsa'],
      'final s = EdDsa.sign(key, m);': ['eddsa'],
      'final s = PureEdDSA();': ['eddsa'],
      "const alg = 'eddsa';": ['eddsa'],
      'final a = Ed448();': ['curve25519', 'eddsa'],
      "const key = 'ssh-ed25519 AAAA';": ['curve25519', 'eddsa'],

      // Curves other than P-384 and P-521
      'final c = ECCurve_secp256r1();': ['elliptic-curve', 'other-curve'],
      "const curve = 'prime256v1';": ['elliptic-curve', 'other-curve'],
      "const curve = 'P-256';": ['elliptic-curve', 'other-curve'],
      "const key = 'ecdsa-sha2-nistp256';": [
        'ecdsa',
        'elliptic-curve',
        'other-curve',
      ],
      "const curve = 'brainpoolP256r1';": ['elliptic-curve', 'other-curve'],
      "const curve = 'P-224';": ['other-curve'],
      'final c = ECCurve_secp224r1();': ['other-curve'],
      'final c = ECCurve_secp192k1();': ['other-curve'],
      "const curve = 'prime192v1';": ['other-curve'],
      "const curve = 'sect233k1';": ['other-curve'],
      "const curve = 'K-283';": ['other-curve'],
      "const curve = 'nistp224';": ['other-curve'],
      "const curve = 'FRP256v1';": ['other-curve'],
      'final a = X448();': ['curve25519', 'other-curve'],
      "const name = 'Curve25519';": ['curve25519', 'other-curve'],
      "const group = 'X25519MLKEM768';": [
        'curve25519',
        'other-curve',
        'ml-kem-level',
      ],

      // P-384 and P-521 stay with the general rule
      'final c = ECCurve_secp384r1();': ['elliptic-curve'],
      "const curve = 'P-384';": ['elliptic-curve'],
      "const curve = 'nistp521';": ['elliptic-curve'],
      'final c = ECCurve_secp521r1();': ['elliptic-curve'],

      // RSA key sizes
      "const alg = 'RSA-2048';": ['rsa', 'rsa-short-key'],
      'final k = rsa1024();': ['rsa', 'rsa-short-key'],
      'final p = RSAKeyGeneratorParameters(e, 2048, 64);': [
        'rsa',
        'rsa-short-key',
      ],
      'final pair = generateRSAKeyPair(keySize: 1024);': ['rsa-short-key'],
      'const rsaModulusBits = 1536;': ['rsa', 'rsa-short-key'],
      'final bits = 2048; final g = RSAKeyGenerator();': [
        'rsa-short-key',
        'rsa',
      ],
      "const alg = 'RSA-3072';": ['rsa'],
      'final p = RSAKeyGeneratorParameters(e, 4096, 64);': ['rsa'],
      'final pair = generateRSAKeyPair(keySize: 3072);': <String>[],

      // Diffie-Hellman groups
      "const kex = 'diffie-hellman-group1-sha1';": [
        'diffie-hellman',
        'dh-short-group',
        'sha1',
      ],
      "const kex = 'diffie-hellman-group14-sha256';": [
        'diffie-hellman',
        'dh-short-group',
        'sha2-short',
      ],
      "const group = 'ffdhe2048';": ['diffie-hellman', 'dh-short-group'],
      "const group = 'modp1024';": ['dh-short-group'],
      'final g = DhGroup.modp_1536;': ['dh-short-group'],
      'const group = dhGroup14;': ['dh-short-group'],
      "const group = 'Oakley Group 2';": ['dh-short-group'],
      "const name = 'DH-1024';": ['dh-short-group'],
      "const kex = 'diffie-hellman-group16-sha512';": ['diffie-hellman'],
      "const group = 'modp4096';": <String>[],
      'const group = dhGroup15;': <String>[],

      // DSA
      "const alg = 'DSA';": ['dsa'],
      "const alg = 'SHA256withDSA';": ['sha2-short', 'dsa'],
      'final k = DSAPublicParams(p, q, g, y);': ['dsa'],
      "const alg = 'DSA_SHA384';": ['dsa'],
      "const name = 'DSA key';": ['dsa'],
      "const oid = 'dsa-with-sha256';": ['dsa', 'sha2-short'],
      "const oid = 'id-dsa';": ['dsa'],
      "const key = 'ssh-dss AAAA';": ['dsa'],

      // Pairings
      "const curve = 'BLS12-381';": ['pairing'],
      'final c = Bls12381();': ['pairing'],
      'final c = bn254.g1;': ['pairing'],
      "const curve = 'alt_bn128';": ['pairing'],
      'final s = BlsSignature.fromBytes(b);': ['pairing'],
      'final ok = blsVerify(pk, m, s);': ['pairing'],
      "import 'package:bls_signatures_ffi/bls_signatures_ffi.dart';": [
        'pairing',
        'pairing',
      ],
      "const note = 'optimal ate pairing';": ['pairing'],
      'final e = TatePairing(curve);': ['pairing'],
      "const kind = 'pairing-friendly';": ['pairing'],
      'final c = KzgCommitment(p);': ['pairing'],
      'final proof = groth16.prove(w);': ['pairing'],
    };

    for (final MapEntry(key: source, value: expected) in samples.entries) {
      test(source, () => expect(_ruleIds(source), expected));
    }

    test('reports the size, not the name, when they stand apart', () {
      final finding = scanSource(
        'a.dart',
        'final p = RSAKeyGeneratorParameters(e, 2048, 64);',
      ).last;
      expect(finding.rule.id, 'rsa-short-key');
      expect(finding.match, '2048');
      expect(finding.column, 40);
    });

    test('are all warnings', () {
      for (final id in const [
        'eddsa',
        'other-curve',
        'rsa-short-key',
        'dh-short-group',
        'dsa',
        'pairing',
      ]) {
        final rule = cnsaAuditRules.singleWhere((rule) => rule.id == id);
        expect(rule.severity, AuditSeverity.warning, reason: id);
      }
    });
  });

  group('the jose rule', () {
    const samples = <String, List<String>>{
      "final jwt = JWT(payload).sign(key, algorithm: 'RS256');": ['jose'],
      "const alg = 'PS384';": ['jose'],
      "const header = {'alg': 'ES256', 'typ': 'JWT'};": ['jose'],
      'final a = JWTAlgorithm.ES512;': ['jose'],
      "const alg = 'ES256K';": ['jose'],
      // Left to the older rules, so a place is reported once.
      "const alg = 'ECDH-ES+A256KW';": ['ecdh'],
      "const alg = 'EdDSA';": ['eddsa'],
      // Look-alikes, and the HMAC names, which need no public key
      "const alg = 'HS384';": [],
      'final address = rs2560; final vers = ES2560;': [],
      "const part = 'ARS256'; final ps = cps256;": [],
    };

    for (final MapEntry(key: source, value: expected) in samples.entries) {
      test(source, () => expect(_ruleIds(source), expected));
    }

    test('is a warning', () {
      final rule = cnsaAuditRules.singleWhere((rule) => rule.id == 'jose');
      expect(rule.severity, AuditSeverity.warning);
    });
  });

  group('the new rules leave look-alikes alone', () {
    const samples = <String, List<String>>{
      // DSA inside the names of other algorithms
      "const alg = 'ML-DSA-87';": [],
      "const alg = 'HashML-DSA';": [],
      'final s = MlDsa87.sign(key, message);': [],
      'final k = DsaPrivateKey.tryDecode(copy);': [],
      'final n = dsaSeedLength + dsaPublicKeyLength;': [],
      "import 'mldsa/codec.dart';": [],
      "import 'dsa/codec.dart'; import 'dsa.dart';": [],
      "const file = 'ml_dsa_87.json';": [],
      'final dsa = MlDsa87KeyCodec();': [],
      "const alg = 'ML-DSA-65';": ['ml-dsa-level'],
      "const alg = 'SLH-DSA-SHA2-128s';": ['other-pqc'],
      "const alg = 'slh-dsa-sha2-128s';": ['other-pqc'],
      "const alg = 'FN-DSA';": ['other-pqc'],
      "const alg = 'ECDSA';": ['ecdsa'],
      "const oid = 'ecdsa-with-SHA384';": ['ecdsa'],
      "const alg = 'EC-DSA';": [],
      'final s = EcDsaSigner();': ['ecdsa'],
      "const alg = 'EdDSA';": ['eddsa'],
      'final signedDsaMessage = pack(m);': [],
      'final a = KeyAlgorithm.dsa;': [],
      "const label = 'dsa'; const file = 'dsa.pem';": [],
      'const e = ERROR_DS_DSA_MUST_BE_INT_MASTER;': [],
      'const e = ERROR_DS_NC_STILL_HAS_DSAS;': [],
      "final ci = env.containsKey('DSARI'); final x = IS_DSARI;": [],

      // EdDSA
      'final needDsa = true; final usedDsa = false;': [],
      // The older rule reads the middle of this checksum as a curve.
      "const sha = 'aa007f42fd7abbffcf5ffaa9594b1c6e1ed4487ddeaf2ff1b9508f';": [
        'curve25519',
      ],
      "const context = 'ed25519ctx'; final k = ed448.newKeyPair();": [
        'curve25519',
        'eddsa',
        'curve25519',
        'eddsa',
      ],

      // Numbers and words that look like curves
      // The older rule reads these two as curves. The new one does not.
      'final mask = 0x448; final other = 0x25519;': [
        'curve25519',
        'curve25519',
      ],
      'final p2240 = 1; final up224x = 2; final step192 = 3;': [],
      'final size = Size(224, 256);': [],
      "const paper = 'B-5'; const k = 'K-9';": [],
      'final curve = Curves.easeInOut;': [],

      // Numbers near RSA that are not key sizes
      'final rsaBuffer = Uint8List(1024);': ['rsa'],
      'final c = rsa.encrypt(data.sublist(0, 512));': ['rsa'],
      'final k = RSAKeyGeneratorParameters(e, bits, 64);': ['rsa'],
      'final v = rsaVersion == 1.2048;': ['rsa'],
      'final keySize = 2048;': [],
      'final keyBits = 1024; // an RSA key': [],

      // Diffie-Hellman
      'final width = dhw1024; final g = group14;': [],
      "const name = 'sdh-1024';": [],

      // Pairing two devices, and other uses of the letters
      'await bluetooth.startPairing(device);': [],
      "const title = 'Create pairing';": [],
      'final checked = pairingCheck(device);': [],
      'final course = BlsCourse(); final bls = report.bls;': [],
      "const agency = 'BLS';": [],
      'final isbn256 = lookup(isbn); final tables = bn;': [],
      'final theme = bilinear(a, b);': [],
    };

    for (final MapEntry(key: source, value: expected) in samples.entries) {
      test(source, () => expect(_ruleIds(source), expected));
    }

    test('in comments', () {
      expect(_ruleIds('// Ed25519 and DSA were used here once.'), isEmpty);
      expect(_ruleIds('/// Unlike BLS12-381, this is approved.'), isEmpty);
      expect(_ruleIds('final k = MlKem1024(); // not secp256r1'), isEmpty);
    });

    test('behind ignore comments', () {
      expect(_ruleIds('final a = Ed25519(); // cnsa-audit: ignore'), isEmpty);
      expect(_ruleIds("// cnsa-audit: ignore\nconst alg = 'DSA';\n"), isEmpty);
      expect(
        _ruleIds("// cnsa-audit: ignore-file\nconst c = 'BLS12-381';\n"),
        isEmpty,
      );
    });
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
          (1, 17, 'other-curve'),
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

    test('orders two rules that match the same text as the rule list', () {
      final findings = scanSource('a.dart', 'final a = Ed25519();');
      expect(
        [for (final f in findings) (f.line, f.column, f.rule.id, f.match)],
        [(1, 11, 'curve25519', 'Ed25519'), (1, 11, 'eddsa', 'Ed25519')],
      );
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
    test('keeps every rule of version 1.0.0 with its severity', () {
      const released = {
        'md5': AuditSeverity.error,
        'sha1': AuditSeverity.error,
        'des': AuditSeverity.error,
        'rc4': AuditSeverity.error,
        'sha2-short': AuditSeverity.warning,
        'aes-short-key': AuditSeverity.warning,
        'other-cipher': AuditSeverity.warning,
        'rsa': AuditSeverity.warning,
        'ecdsa': AuditSeverity.warning,
        'ecdh': AuditSeverity.warning,
        'curve25519': AuditSeverity.warning,
        'elliptic-curve': AuditSeverity.warning,
        'diffie-hellman': AuditSeverity.warning,
        'ml-kem-level': AuditSeverity.warning,
        'ml-dsa-level': AuditSeverity.warning,
        'pre-standard-pqc': AuditSeverity.warning,
        'other-pqc': AuditSeverity.warning,
      };
      final rules = {for (final rule in cnsaAuditRules) rule.id: rule.severity};
      for (final MapEntry(key: id, value: severity) in released.entries) {
        expect(rules[id], severity, reason: id);
      }
      // The released rules come first and in their order, so `--list-rules`
      // only grows at the end.
      expect(rules.keys.take(released.length), released.keys);
    });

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
