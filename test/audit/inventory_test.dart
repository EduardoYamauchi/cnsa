// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/pubspec.dart';
import 'package:cnsa/src/audit/scanner.dart';
import 'package:test/test.dart';

List<InventoryEntry> _inventory(String source, {String pubspec = ''}) =>
    buildInventory([
      ...scanSource('lib/a.dart', source),
      ...scanPubspec('pubspec.yaml', pubspec),
    ], sightings: scanForInventory('lib/a.dart', source));

/// The entries as `use algorithm xCount [rules]`.
List<String> _summary(String source, {String pubspec = ''}) => [
  for (final entry in _inventory(source, pubspec: pubspec))
    '${entry.use.jsonName} ${entry.algorithm} x${entry.count} '
        '[${entry.rules.join(' ')}]',
];

/// The names of the algorithms that [source] puts in the inventory.
List<String> _names(String source) => [
  for (final entry in _inventory(source)) entry.algorithm,
];

void main() {
  group('buildInventory', () {
    test('groups algorithms by use, then by name', () {
      const source = '''
final a = X25519();
final b = Ed25519();
final c = Ecdh.p384(length: 48);
final d = ECDSASigner(SHA384Digest());
final e = RSAKeyGenerator();
final f = DiffieHellman(group);
''';
      expect(_summary(source), [
        'key-establishment Diffie-Hellman x1 [diffie-hellman]',
        'key-establishment ECDH x1 [ecdh]',
        'key-establishment X25519 x1 [curve25519 other-curve]',
        'signature ECDSA x1 [ecdsa]',
        'signature Ed25519 x1 [curve25519 eddsa]',
        'unspecified P-384 x1 [elliptic-curve]',
        'unspecified RSA x1 [rsa]',
      ]);
    });

    test('counts every place and keeps the places in order', () {
      final entry = _inventory(
        'final a = X25519();\n'
        'final b = X25519(); final c = x25519;\n',
      ).single;
      expect(entry.algorithm, 'X25519');
      expect(entry.use, CryptoUse.keyEstablishment);
      expect(entry.inCnsa2, isFalse);
      expect(entry.count, 3);
      expect(
        [for (final l in entry.locations) (l.path, l.line, l.column, l.match)],
        [
          ('lib/a.dart', 1, 11, 'X25519'),
          ('lib/a.dart', 2, 11, 'X25519'),
          ('lib/a.dart', 2, 31, 'x25519'),
        ],
      );
    });

    test('orders the places of several files by path', () {
      final entry = buildInventory([
        ...scanSource('lib/b.dart', 'final a = X25519();'),
        ...scanSource('lib/a.dart', '\n\nfinal a = X25519();'),
        ...scanSource('lib/a.dart', 'final a = X25519();'),
      ]).single;
      expect(
        [for (final l in entry.locations) (l.path, l.line)],
        [('lib/a.dart', 1), ('lib/a.dart', 3), ('lib/b.dart', 1)],
      );
    });

    test('counts a place once when two rules report it', () {
      expect(_summary('final c = ECCurve_secp256r1();'), [
        'unspecified P-256 x1 [elliptic-curve other-curve]',
      ]);
      expect(_summary("const kex = 'diffie-hellman-group14-sha256';"), [
        'key-establishment Diffie-Hellman 2048-bit x1 '
            '[dh-short-group diffie-hellman]',
      ]);
    });

    test('keeps two curves on one line apart', () {
      expect(_summary("const curves = ['secp256r1', 'secp384r1'];"), [
        'unspecified P-256 x1 [elliptic-curve other-curve]',
        'unspecified P-384 x1 [elliptic-curve]',
      ]);
    });

    test('tells P-384 and P-521 from the other curves', () {
      const names = {
        'secp256r1': 'P-256',
        'prime256v1': 'P-256',
        'nistp256': 'P-256',
        'P-256': 'P-256',
        'p256': 'P-256',
        'secp384r1': 'P-384',
        'nistp384': 'P-384',
        'P-384': 'P-384',
        'secp521r1': 'P-521',
        'P521': 'P-521',
        'secp224r1': 'P-224',
        'nistp224': 'P-224',
        'prime192v1': 'P-192',
        'prime192v2': 'prime192v2',
        'prime239v1': 'prime239v1',
        'secp256k1': 'secp256k1',
        'SECP256K1': 'secp256k1',
        'secp160r2': 'secp160r2',
        'sect233k1': 'sect233k1',
        'sect571r1': 'sect571r1',
        'K-283': 'K-283',
        'B-571': 'B-571',
        'nistk163': 'K-163',
        'nistb409': 'B-409',
        'brainpoolP256r1': 'brainpoolP256r1',
        'brainpoolP512t1': 'brainpoolP512t1',
        'BRAINPOOL': 'Brainpool',
        'FRP256v1': 'FRP256v1',
        'curve25519': 'Curve25519',
        'Curve448': 'Curve448',
      };
      for (final MapEntry(key: written, value: name) in names.entries) {
        final entry = _inventory("const curve = '$written';").single;
        expect(entry.algorithm, name, reason: written);
        expect(entry.use, CryptoUse.unspecified, reason: written);
        expect(
          entry.rules.contains('other-curve'),
          !const {'P-384', 'P-521'}.contains(name),
          reason: written,
        );
      }
    });

    test('names X25519 and X448 as key establishment', () {
      expect(_summary('final a = X448(); final b = x25519;'), [
        'key-establishment X25519 x1 [curve25519 other-curve]',
        'key-establishment X448 x1 [curve25519 other-curve]',
      ]);
    });

    test('names the EdDSA variants as signatures', () {
      expect(
        _summary("final a = Ed448(); const b = 'EdDSA'; final c = ed25519;"),
        [
          'signature Ed25519 x1 [curve25519 eddsa]',
          'signature Ed448 x1 [curve25519 eddsa]',
          'signature EdDSA x1 [eddsa]',
        ],
      );
    });

    test('records an RSA key size and drops the bare name of its line', () {
      expect(
        _summary(
          'final p = RSAKeyGenerator(RSAKeyGeneratorParameters(e, 2048, 64));',
        ),
        ['unspecified RSA-2048 x1 [rsa rsa-short-key]'],
      );
      expect(_summary("const a = 'RSA-1024'; final b = rsa2048;"), [
        'unspecified RSA-1024 x1 [rsa rsa-short-key]',
        'unspecified RSA-2048 x1 [rsa rsa-short-key]',
      ]);
      expect(_summary('final pair = generateRSAKeyPair(keySize: 1024);'), [
        'unspecified RSA-1024 x1 [rsa-short-key]',
      ]);
    });

    test('records an RSA key size of 3072 bits or more without a rule', () {
      expect(
        _summary(
          "const a = 'RSA-4096';\n"
          'final p = RSAKeyGeneratorParameters(e, 3072, 64);\n'
          'final r = rsa.sign(m);\n',
        ),
        [
          'unspecified RSA x1 [rsa]',
          'unspecified RSA-3072 x1 [rsa]',
          'unspecified RSA-4096 x1 [rsa]',
        ],
      );
    });

    test('records the size of a Diffie-Hellman group', () {
      const groups = {
        'diffie-hellman-group1-sha1': '1024',
        'diffie-hellman-group14-sha1': '2048',
        'diffie-hellman-group15-sha512': '3072',
        'diffie-hellman-group16-sha512': '4096',
        'diffie-hellman-group18-sha512': '8192',
        'Oakley Group 1': '768',
        'oakley_group_2': '1024',
        'DH group 5': '1536',
        'dh-group-14': '2048',
        'DH_GROUP_22': '1024',
        'dhGroup24': '2048',
        'modp768': '768',
        'MODP_2048': '2048',
        'modp3072': '3072',
        'ffdhe2048': '2048',
        'ffdhe4096': '4096',
        'DH-1024': '1024',
        'dhe_2048': '2048',
      };
      for (final MapEntry(key: written, value: bits) in groups.entries) {
        final entry = _inventory("const group = '$written';").single;
        expect(entry.algorithm, 'Diffie-Hellman $bits-bit', reason: written);
        expect(entry.use, CryptoUse.keyEstablishment, reason: written);
        expect(
          entry.rules.contains('dh-short-group'),
          int.parse(bits) < 3072,
          reason: written,
        );
      }
      expect(_names("const kex = 'diffie-hellman-group-exchange-sha512';"), [
        'Diffie-Hellman',
      ]);
    });

    test('names DSA and the pairing-based schemes', () {
      expect(
        _summary(
          "const a = 'SHA384withDSA'; const b = 'BLS12-381'; "
          'final c = Bls12_377(); final d = bn254; '
          "const e = 'alt_bn128'; final f = BlsSignature(); "
          "const g = 'Tate pairing'; final h = KzgProof(); "
          'final i = groth16;',
        ),
        [
          'signature BLS signatures x1 [pairing]',
          'signature DSA x1 [dsa]',
          'unspecified alt_bn128 x1 [pairing]',
          'unspecified BLS12-377 x1 [pairing]',
          'unspecified BLS12-381 x1 [pairing]',
          'unspecified BN254 x1 [pairing]',
          'unspecified Groth16 x1 [pairing]',
          'unspecified KZG x1 [pairing]',
          'unspecified Pairing-based cryptography x1 [pairing]',
        ],
      );
    });

    test('names the curve and the use of a JOSE algorithm', () {
      expect(
        _summary(
          "const a = 'RS256'; const b = 'PS512'; const c = 'ES256'; "
          "const d = 'ES384'; const e = 'ES512'; const f = 'ES256K';",
        ),
        [
          'signature P-256 x1 [jose]',
          'signature P-384 x1 [jose]',
          'signature P-521 x1 [jose]',
          'signature RSA x2 [jose]',
          'signature secp256k1 x1 [jose]',
        ],
      );
    });

    test('lists the post-quantum algorithms outside the suite', () {
      expect(
        _summary(
          'final a = MlKem768(); final b = MlDsa65(); final c = Kyber1024(); '
          'final d = Dilithium5(); final e = SlhDsa(); '
          "const f = 'falcon-512'; const g = 'SPHINCS+'; const h = 'FN-DSA';",
        ),
        [
          'key-establishment Kyber x1 [pre-standard-pqc]',
          'key-establishment ML-KEM-768 x1 [ml-kem-level]',
          'signature Dilithium x1 [pre-standard-pqc]',
          'signature Falcon x1 [other-pqc]',
          'signature FN-DSA x1 [other-pqc]',
          'signature ML-DSA-65 x1 [ml-dsa-level]',
          'signature SLH-DSA x1 [other-pqc]',
          'signature SPHINCS+ x1 [other-pqc]',
        ],
      );
    });

    test('lists the CNSA 2.0 algorithms, which are not findings', () {
      const source = '''
final k = MlKem1024.generateKeyPair(); const a = 'ML-KEM-1024';
final s = MlDsa87.sign(key, message);
final ok = Lms.verify(publicKey, message, signature);
const parameters = 'LMS_SHA256_M24_H10'; const tree = 'HSS/LMS';
final x = XmssVerifier();
''';
      expect(scanSource('lib/a.dart', source), isEmpty);
      final inventory = _inventory(source);
      expect(
        [
          for (final e in inventory)
            '${e.use.jsonName} ${e.algorithm} x${e.count} ${e.inCnsa2} '
                '${e.rules}',
        ],
        [
          'key-establishment ML-KEM-1024 x2 true []',
          'signature LMS x3 true []',
          'signature ML-DSA-87 x1 true []',
          'signature XMSS x1 true []',
        ],
      );
    });

    test('does not take a learning management system for LMS', () {
      expect(
        _names('final service = LmsService(); final lms = Lms();'),
        isEmpty,
      );
    });

    test('reads a hybrid name as its two algorithms', () {
      expect(_summary("const group = 'X25519MLKEM768';"), [
        'key-establishment ML-KEM-768 x1 [ml-kem-level]',
        'key-establishment X25519 x1 [curve25519 other-curve]',
      ]);
    });

    test('leaves out findings that are not about public keys', () {
      expect(
        _names(
          'final a = md5; final b = sha256; final c = AesGcm.with128bits(); '
          'final d = Chacha20(); final mask = 0x448;',
        ),
        isEmpty,
      );
      expect(buildInventory(const []), isEmpty);
    });

    test('adds the packages built around a public-key algorithm', () {
      const pubspec = '''
dependencies:
  x25519: any
  pinenacl: any
  ed25519_edwards: any
  fast_rsa: any
  secp256r1: any
  bls_dart: any
  diffie_hellman: any
  post_quantum: any
  elliptic: any
  rc4: any
  crypto: any
''';
      expect(_summary('final a = X25519();', pubspec: pubspec), [
        'key-establishment Diffie-Hellman x1 [dependency-outside-suite]',
        'key-establishment Kyber x1 [dependency-outside-suite]',
        'key-establishment X25519 x3 '
            '[curve25519 dependency-outside-suite other-curve]',
        'signature BLS signatures x1 [dependency-outside-suite]',
        'signature Dilithium x1 [dependency-outside-suite]',
        'signature Ed25519 x2 [dependency-outside-suite]',
        'unspecified Elliptic curve x1 [dependency-outside-suite]',
        'unspecified P-256 x1 [dependency-outside-suite]',
        'unspecified RSA x1 [dependency-outside-suite]',
      ]);
      final x25519 = _inventory(
        '',
        pubspec: pubspec,
      ).firstWhere((entry) => entry.algorithm == 'X25519');
      expect(
        [for (final l in x25519.locations) (l.path, l.line, l.match)],
        [('pubspec.yaml', 2, 'x25519'), ('pubspec.yaml', 3, 'pinenacl')],
      );
    });

    test('cannot be modified', () {
      final entry = _inventory('final a = X25519();').single;
      expect(entry.rules.clear, throwsUnsupportedError);
      expect(entry.locations.clear, throwsUnsupportedError);
    });
  });

  group('scanForInventory', () {
    test('reports the position and the matched text', () {
      final sighting = scanForInventory(
        'lib/kem.dart',
        '\nfinal k = MlKem1024.generateKeyPair();\n',
      ).single;
      expect(sighting.kind, 'ml-kem-1024');
      expect(sighting.path, 'lib/kem.dart');
      expect(sighting.line, 2);
      expect(sighting.column, 11);
      expect(sighting.match, 'MlKem1024');
    });

    test('skips comments and honours the ignore comments', () {
      expect(
        scanForInventory('a.dart', '// MlKem1024 is used below.'),
        isEmpty,
      );
      expect(
        scanForInventory(
          'a.dart',
          'final k = MlKem1024(); // cnsa-audit: ignore',
        ),
        isEmpty,
      );
      expect(
        scanForInventory(
          'a.dart',
          '// cnsa-audit: ignore\nfinal k = MlKem1024();\nfinal s = MlDsa87();',
        ).single.kind,
        'ml-dsa-87',
      );
      expect(
        scanForInventory(
          'a.dart',
          '// cnsa-audit: ignore-file\nfinal k = MlKem1024();',
        ),
        isEmpty,
      );
    });

    test('does not read other parameter sets as the ones of the suite', () {
      expect(
        scanForInventory(
          'a.dart',
          'final a = MlKem768(); final b = MlDsa65(); final c = MlDsa870();',
        ),
        isEmpty,
      );
    });
  });

  test('an ignored line is in neither the findings nor the inventory', () {
    expect(_names('final a = X25519(); // cnsa-audit: ignore'), isEmpty);
    expect(_names('// cnsa-audit: ignore-file\nfinal a = Ed25519();'), isEmpty);
  });

  test('a comment is in neither the findings nor the inventory', () {
    expect(_names('// We used Ed25519 and ML-KEM-1024 here.'), isEmpty);
  });
}
