// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

// The keys and certificates of these tests are made when the tests run, by
// this package and by OpenSSL, so no key file is kept in the repository.

@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/key_files.dart';
import 'package:test/test.dart';

/// Whether the local `openssl` can make an Ed25519 key, which every
/// version since 1.1.1 can.
bool _hasOpenssl() {
  try {
    return Process.runSync('openssl', [
          'genpkey',
          '-algorithm',
          'ED25519',
        ]).exitCode ==
        0;
  } on ProcessException {
    return false;
  }
}

/// The algorithm, use and match of each sighting, for short expectations.
List<String> _describe(List<InventorySighting> sightings) => [
  for (final sighting in sightings)
    '${sighting.line} ${sighting.algorithm} ${sighting.use!.jsonName} '
        '${sighting.match}${sighting.inCnsa2 ? ' cnsa' : ''}',
];

void main() {
  group('scanKeyFile with keys of this package', () {
    final kem = MlKem1024.generateKeyPair();
    final dsa = MlDsa87.generateKeyPair();

    test('reads ML-KEM-1024 and ML-DSA-87 keys in PEM and DER', () {
      expect(
        _describe(
          scanKeyFile(
            'kem.pem',
            utf8.encode(MlKem1024KeyCodec.privateKeyToPem(kem)),
          ),
        ),
        ['1 ML-KEM-1024 key-establishment private key cnsa'],
      );
      expect(
        _describe(
          scanKeyFile(
            'kem.der',
            MlKem1024KeyCodec.publicKeyToDer(kem.encapsulationKey),
          ),
        ),
        ['1 ML-KEM-1024 key-establishment public key cnsa'],
      );
      expect(
        _describe(scanKeyFile('dsa.der', MlDsa87KeyCodec.privateKeyToDer(dsa))),
        ['1 ML-DSA-87 signature private key cnsa'],
      );
    });

    test('reports every block of a PEM file at its BEGIN line', () {
      final text = [
        'Two keys of one service',
        MlDsa87KeyCodec.publicKeyToPem(dsa.publicKey),
        '',
        MlKem1024KeyCodec.publicKeyToPem(kem.encapsulationKey),
      ].join('\n');
      final dsaLines = MlDsa87KeyCodec.publicKeyToPem(
        dsa.publicKey,
      ).trimRight().split('\n').length;
      expect(_describe(scanKeyFile('both.pem', utf8.encode(text))), [
        '2 ML-DSA-87 signature public key cnsa',
        '${4 + dsaLines} ML-KEM-1024 key-establishment public key cnsa',
      ]);
    });

    test('skips what it cannot read and never throws', () {
      expect(scanKeyFile('empty.pem', Uint8List(0)), isEmpty);
      expect(
        scanKeyFile('text.pub', utf8.encode('ssh-ed25519 AAAA x')),
        isEmpty,
      );
      expect(
        scanKeyFile(
          'bad.pem',
          utf8.encode(
            '-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----',
          ),
        ),
        isEmpty,
      );

      final random = Random(20261206);
      final valid = [
        MlKem1024KeyCodec.publicKeyToDer(kem.encapsulationKey),
        MlDsa87KeyCodec.privateKeyToDer(dsa),
      ];
      for (var round = 0; round < 2000; round++) {
        final damaged = Uint8List.fromList(valid[round % 2]);
        for (var change = 0; change <= round % 4; change++) {
          damaged[random.nextInt(min(damaged.length, 64))] = random.nextInt(
            256,
          );
        }
        final cut = round.isEven
            ? damaged
            : damaged.sublist(0, random.nextInt(damaged.length));
        // Any result is fine. Throwing is not.
        scanKeyFile('fuzz.der', cut);
      }
    });
  });

  group('scanKeyFile with keys and certificates of OpenSSL', () {
    late Directory workspace;

    setUp(() {
      workspace = Directory.systemTemp.createTempSync('cnsa_key_files_');
    });

    tearDown(() {
      workspace.deleteSync(recursive: true);
    });

    /// Runs `openssl` in the workspace and returns the bytes of [output].
    Uint8List openssl(List<String> arguments, String output) {
      final result = Process.runSync(
        'openssl',
        arguments,
        workingDirectory: workspace.path,
      );
      expect(result.exitCode, 0, reason: '${result.stderr}');
      return File('${workspace.path}/$output').readAsBytesSync();
    }

    /// A self-signed certificate for the key in [keyFile], signed with
    /// SHA-384.
    Uint8List certificate(String keyFile, String output, {bool der = false}) =>
        openssl([
          'req',
          '-new',
          '-x509',
          '-key',
          keyFile,
          '-sha384',
          '-subj',
          '/CN=cnsa audit test',
          '-days',
          '1',
          if (der) ...['-outform', 'DER'],
          '-out',
          output,
        ], output);

    test('reads RSA keys with their size', () {
      final private = openssl([
        'genpkey',
        '-algorithm',
        'RSA',
        '-pkeyopt',
        'rsa_keygen_bits:2048',
        '-out',
        'rsa.pem',
      ], 'rsa.pem');
      expect(_describe(scanKeyFile('rsa.pem', private)), [
        '1 RSA-2048 unspecified private key',
      ]);
      final public = openssl([
        'pkey',
        '-in',
        'rsa.pem',
        '-pubout',
        '-out',
        'rsa.pub',
      ], 'rsa.pub');
      expect(_describe(scanKeyFile('rsa.pub', public)), [
        '1 RSA-2048 unspecified public key',
      ]);
      final traditional = openssl([
        'pkey',
        '-in',
        'rsa.pem',
        '-traditional',
        '-out',
        'rsa.key',
      ], 'rsa.key');
      expect(_describe(scanKeyFile('rsa.key', traditional)), [
        '1 RSA-2048 unspecified private key',
      ]);
      final pkcs1 = openssl([
        'rsa',
        '-in',
        'rsa.pem',
        '-RSAPublicKey_out',
        '-out',
        'rsa1.pub',
      ], 'rsa1.pub');
      expect(utf8.decode(pkcs1), contains('BEGIN RSA PUBLIC KEY'));
      expect(_describe(scanKeyFile('rsa1.pub', pkcs1)), [
        '1 RSA-2048 unspecified public key',
      ]);
      expect(
        _describe(scanKeyFile('rsa.crt', certificate('rsa.pem', 'rsa.crt'))),
        [
          '1 RSA-2048 unspecified certificate key',
          '1 RSA signature certificate signature',
        ],
      );
    });

    test('reads the curve of an EC key, in PEM and DER', () {
      final private = openssl([
        'genpkey',
        '-algorithm',
        'EC',
        '-pkeyopt',
        'ec_paramgen_curve:P-384',
        '-out',
        'ec.pem',
      ], 'ec.pem');
      expect(_describe(scanKeyFile('ec.pem', private)), [
        '1 P-384 unspecified private key',
      ]);
      final sec1 = openssl(['ec', '-in', 'ec.pem', '-out', 'ec.key'], 'ec.key');
      expect(_describe(scanKeyFile('ec.key', sec1)), [
        '1 P-384 unspecified private key',
      ]);
      final der = certificate('ec.pem', 'ec.der', der: true);
      expect(_describe(scanKeyFile('ec.der', der)), [
        '1 P-384 unspecified certificate key',
        '1 ECDSA signature certificate signature',
      ]);
    });

    test('reads Ed25519 and X25519 keys', () {
      final ed = openssl([
        'genpkey',
        '-algorithm',
        'ED25519',
        '-out',
        'ed.pem',
      ], 'ed.pem');
      expect(_describe(scanKeyFile('ed.pem', ed)), [
        '1 Ed25519 signature private key',
      ]);
      expect(
        _describe(scanKeyFile('ed.crt', certificate('ed.pem', 'ed.crt'))),
        [
          '1 Ed25519 signature certificate key',
          '1 Ed25519 signature certificate signature',
        ],
      );
      final x = openssl([
        'genpkey',
        '-algorithm',
        'X25519',
        '-out',
        'x.pem',
      ], 'x.pem');
      expect(_describe(scanKeyFile('x.pem', x)), [
        '1 X25519 key-establishment private key',
      ]);
    });

    test('skips an encrypted private key', () {
      openssl(['genpkey', '-algorithm', 'ED25519', '-out', 'ed.pem'], 'ed.pem');
      final encrypted = openssl([
        'pkcs8',
        '-topk8',
        '-in',
        'ed.pem',
        '-passout',
        'pass:not-a-secret',
        '-out',
        'encrypted.pem',
      ], 'encrypted.pem');
      expect(scanKeyFile('encrypted.pem', encrypted), isEmpty);
    });
  }, skip: _hasOpenssl() ? null : 'needs the openssl command line tool');

  group('isKeyFileName', () {
    test('knows the endings of key files, in any case', () {
      for (final name in ['a.pem', 'b.CRT', 'c.cer', 'd.der', 'e.key']) {
        expect(isKeyFileName(name), isTrue, reason: name);
      }
      expect(isKeyFileName('id_ed25519.pub'), isTrue);
      expect(isKeyFileName('key.p8'), isTrue);
      expect(isKeyFileName('keys.dart'), isFalse);
      expect(isKeyFileName('pem.txt'), isFalse);
    });
  });

  group('the inventory', () {
    test('lists key files next to the source and marks the suite', () {
      final inventory = buildInventory(
        const [],
        sightings: const [
          InventorySighting(
            kind: keyFileKind,
            path: 'certs/server.crt',
            line: 1,
            column: 1,
            match: 'certificate key',
            algorithm: 'RSA-2048',
            use: CryptoUse.unspecified,
          ),
          InventorySighting(
            kind: 'ml-kem-1024',
            path: 'lib/session.dart',
            line: 3,
            column: 7,
            match: 'MlKem1024',
          ),
          InventorySighting(
            kind: keyFileKind,
            path: 'keys/kem.pem',
            line: 1,
            column: 1,
            match: 'private key',
            algorithm: 'ML-KEM-1024',
            use: CryptoUse.keyEstablishment,
            inCnsa2: true,
          ),
        ],
      );
      expect(
        [
          for (final entry in inventory)
            '${entry.algorithm} ${entry.count} ${entry.inCnsa2} ${entry.rules}',
        ],
        ['ML-KEM-1024 2 true []', 'RSA-2048 1 false []'],
      );
    });
  });
}
