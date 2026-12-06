// Interoperability with OpenSSL, an implementation written independently of
// this package.
//
// The tests run each operation on one side and its counterpart on the other:
// keys made by OpenSSL are used by this package and the reverse. They need
// the `openssl` command line tool at version 3.5 or later, the first release
// with ML-KEM and ML-DSA, and skip themselves when it is not available.

@TestOn('vm')
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import '../support/hex.dart';

/// Whether the local `openssl` can generate keys for [algorithm].
bool _supports(String algorithm) {
  try {
    final result = Process.runSync('openssl', [
      'genpkey',
      '-algorithm',
      algorithm,
    ]);
    return result.exitCode == 0;
  } on ProcessException {
    return false;
  }
}

/// Whether the local `openssl` has the `mac` command of version 3.0.
bool _supportsMac() {
  try {
    final result = Process.runSync('openssl', [
      'mac',
      '-digest',
      'SHA384',
      '-macopt',
      'hexkey:00',
      'HMAC',
    ]);
    return result.exitCode == 0;
  } on ProcessException {
    return false;
  }
}

void main() {
  final skipReason = _supports('ML-KEM-1024') && _supports('ML-DSA-87')
      ? null
      : 'needs the openssl command line tool, version 3.5 or later';
  final hmacSkipReason = _supportsMac()
      ? null
      : 'needs the openssl command line tool, version 3.0 or later';

  late Directory workspace;

  String path(String name) => '${workspace.path}/$name';

  Uint8List read(String name) => File(path(name)).readAsBytesSync();

  void write(String name, List<int> bytes) =>
      File(path(name)).writeAsBytesSync(bytes);

  /// Runs `openssl` in the workspace and returns whether it succeeded.
  bool openssl(List<String> arguments) {
    final result = Process.runSync(
      'openssl',
      arguments,
      workingDirectory: workspace.path,
    );
    return result.exitCode == 0;
  }

  /// Runs `openssl` in the workspace and returns what it printed, as
  /// lowercase hex without separators.
  String opensslHex(List<String> arguments) {
    final result = Process.runSync(
      'openssl',
      arguments,
      workingDirectory: workspace.path,
    );
    expect(result.exitCode, 0, reason: '${result.stderr}');
    return (result.stdout as String).trim().replaceAll(':', '').toLowerCase();
  }

  /// Generates an OpenSSL key pair and returns the raw public key together
  /// with the DER header that precedes it in a SubjectPublicKeyInfo.
  (Uint8List, Uint8List) generateWithOpenssl(
    String algorithm,
    String name,
    int publicKeyLength,
  ) {
    expect(
      openssl(['genpkey', '-algorithm', algorithm, '-out', '$name.pem']),
      isTrue,
    );
    expect(
      openssl([
        'pkey',
        '-in',
        '$name.pem',
        '-pubout',
        '-outform',
        'DER',
        '-out',
        '$name.der',
      ]),
      isTrue,
    );
    final der = read('$name.der');
    final headerLength = der.length - publicKeyLength;
    return (der.sublist(headerLength), der.sublist(0, headerLength));
  }

  setUp(() {
    workspace = Directory.systemTemp.createTempSync('cnsa_interop_');
  });

  tearDown(() {
    workspace.deleteSync(recursive: true);
  });

  group('OpenSSL interoperability', () {
    test('OpenSSL decapsulates what this package encapsulates', () {
      final (encapsulationKey, _) = generateWithOpenssl(
        'ML-KEM-1024',
        'kem',
        MlKem1024.encapsulationKeyLength,
      );
      final sent = MlKem1024.encapsulate(encapsulationKey);
      write('ciphertext.bin', sent.ciphertext);

      expect(
        openssl([
          'pkeyutl',
          '-decap',
          '-inkey',
          'kem.pem',
          '-in',
          'ciphertext.bin',
          '-secret',
          'secret.bin',
        ]),
        isTrue,
      );
      expect(read('secret.bin'), sent.sharedSecret);
    });

    test('this package decapsulates what OpenSSL encapsulates', () {
      final (_, header) = generateWithOpenssl(
        'ML-KEM-1024',
        'kem',
        MlKem1024.encapsulationKeyLength,
      );
      final keyPair = MlKem1024.generateKeyPair();
      write('ours.der', [...header, ...keyPair.encapsulationKey]);

      expect(
        openssl([
          'pkeyutl',
          '-encap',
          '-pubin',
          '-inkey',
          'ours.der',
          '-keyform',
          'DER',
          '-out',
          'ciphertext.bin',
          '-secret',
          'secret.bin',
        ]),
        isTrue,
      );
      expect(
        MlKem1024.decapsulate(keyPair.decapsulationKey, read('ciphertext.bin')),
        read('secret.bin'),
      );
    });

    test('this package verifies what OpenSSL signs', () {
      final (publicKey, _) = generateWithOpenssl(
        'ML-DSA-87',
        'dsa',
        MlDsa87.publicKeyLength,
      );
      final message = pattern(300, 41);
      final context = pattern(12, 42);
      write('message.bin', message);

      expect(
        openssl([
          'pkeyutl',
          '-sign',
          '-inkey',
          'dsa.pem',
          '-in',
          'message.bin',
          '-out',
          'plain.sig',
        ]),
        isTrue,
      );
      expect(
        openssl([
          'pkeyutl',
          '-sign',
          '-inkey',
          'dsa.pem',
          '-in',
          'message.bin',
          '-out',
          'context.sig',
          '-pkeyopt',
          'hexcontext-string:${hexEncode(context)}',
        ]),
        isTrue,
      );

      expect(MlDsa87.verify(publicKey, message, read('plain.sig')), isTrue);
      expect(
        MlDsa87.verify(
          publicKey,
          message,
          read('context.sig'),
          context: context,
        ),
        isTrue,
      );
      expect(MlDsa87.verify(publicKey, message, read('context.sig')), isFalse);
    });

    test('OpenSSL verifies what this package signs', () {
      final (_, header) = generateWithOpenssl(
        'ML-DSA-87',
        'dsa',
        MlDsa87.publicKeyLength,
      );
      final keyPair = MlDsa87.generateKeyPair();
      final message = pattern(300, 43);
      final context = pattern(12, 44);
      write('ours.der', [...header, ...keyPair.publicKey]);
      write('message.bin', message);
      write('plain.sig', MlDsa87.sign(keyPair.privateKey, message));
      write(
        'context.sig',
        MlDsa87.sign(keyPair.privateKey, message, context: context),
      );

      List<String> verify(String signature, [List<String> extra = const []]) =>
          [
            'pkeyutl',
            '-verify',
            '-pubin',
            '-inkey',
            'ours.der',
            '-keyform',
            'DER',
            '-in',
            'message.bin',
            '-sigfile',
            signature,
            ...extra,
          ];
      final contextOption = [
        '-pkeyopt',
        'hexcontext-string:${hexEncode(context)}',
      ];

      expect(openssl(verify('plain.sig')), isTrue);
      expect(openssl(verify('context.sig', contextOption)), isTrue);
      expect(openssl(verify('context.sig')), isFalse);
      expect(openssl(verify('plain.sig', contextOption)), isFalse);
    });
  }, skip: skipReason);

  group('OpenSSL key files', () {
    /// The three private key formats of RFC 9935 and RFC 9881, by the names
    /// OpenSSL gives them.
    const formats = ['seed-only', 'priv-only', 'seed-priv'];

    for (final format in formats) {
      test('ML-KEM-1024 private key written by OpenSSL as $format', () {
        expect(
          openssl([
            'genpkey',
            '-algorithm',
            'ML-KEM-1024',
            '-provparam',
            'ml-kem.output_formats=$format',
            '-out',
            'kem.pem',
          ]),
          isTrue,
        );
        expect(
          openssl(['pkey', '-in', 'kem.pem', '-pubout', '-out', 'kem.pub']),
          isTrue,
        );

        final keyPair = MlKem1024KeyCodec.privateKeyFromPem(
          File(path('kem.pem')).readAsStringSync(),
        );
        final publicKey = MlKem1024KeyCodec.publicKeyFromPem(
          File(path('kem.pub')).readAsStringSync(),
        );
        expect(keyPair.encapsulationKey, publicKey);
        expect(keyPair.seed, format == 'priv-only' ? isNull : hasLength(64));

        // The imported key must work against OpenSSL's copy of it.
        final sent = MlKem1024.encapsulate(publicKey);
        write('ciphertext.bin', sent.ciphertext);
        expect(
          openssl([
            'pkeyutl',
            '-decap',
            '-inkey',
            'kem.pem',
            '-in',
            'ciphertext.bin',
            '-secret',
            'secret.bin',
          ]),
          isTrue,
        );
        expect(read('secret.bin'), sent.sharedSecret);
        expect(
          MlKem1024.decapsulate(keyPair.decapsulationKey, sent.ciphertext),
          sent.sharedSecret,
        );
      });

      test('ML-DSA-87 private key written by OpenSSL as $format', () {
        expect(
          openssl([
            'genpkey',
            '-algorithm',
            'ML-DSA-87',
            '-provparam',
            'ml-dsa.output_formats=$format',
            '-out',
            'dsa.pem',
          ]),
          isTrue,
        );
        expect(
          openssl(['pkey', '-in', 'dsa.pem', '-pubout', '-out', 'dsa.pub']),
          isTrue,
        );

        final keyPair = MlDsa87KeyCodec.privateKeyFromPem(
          File(path('dsa.pem')).readAsStringSync(),
        );
        expect(
          keyPair.publicKey,
          MlDsa87KeyCodec.publicKeyFromPem(
            File(path('dsa.pub')).readAsStringSync(),
          ),
        );
        expect(keyPair.seed, format == 'priv-only' ? isNull : hasLength(32));

        final message = pattern(200, 51);
        write('message.bin', message);
        write('ours.sig', MlDsa87.sign(keyPair.privateKey, message));
        expect(
          openssl([
            'pkeyutl',
            '-verify',
            '-pubin',
            '-inkey',
            'dsa.pub',
            '-in',
            'message.bin',
            '-sigfile',
            'ours.sig',
          ]),
          isTrue,
        );
      });
    }

    test('OpenSSL reads the key files this package writes', () {
      final kem = MlKem1024.generateKeyPair();
      final dsa = MlDsa87.generateKeyPair();
      final expandedKem = MlKem1024.keyPairFromDecapsulationKey(
        kem.decapsulationKey,
      );
      final expandedDsa = MlDsa87.keyPairFromPrivateKey(dsa.privateKey);

      final files = {
        'kem': (
          MlKem1024KeyCodec.privateKeyToPem(kem),
          MlKem1024KeyCodec.publicKeyToPem(kem.encapsulationKey),
        ),
        'kem-expanded': (
          MlKem1024KeyCodec.privateKeyToPem(expandedKem),
          MlKem1024KeyCodec.publicKeyToPem(kem.encapsulationKey),
        ),
        'dsa': (
          MlDsa87KeyCodec.privateKeyToPem(dsa),
          MlDsa87KeyCodec.publicKeyToPem(dsa.publicKey),
        ),
        'dsa-expanded': (
          MlDsa87KeyCodec.privateKeyToPem(expandedDsa),
          MlDsa87KeyCodec.publicKeyToPem(dsa.publicKey),
        ),
      };

      for (final MapEntry(key: name, value: (privatePem, publicPem))
          in files.entries) {
        File(path('$name.pem')).writeAsStringSync(privatePem);
        File(path('$name.pub')).writeAsStringSync(publicPem);

        // OpenSSL derives the public key from our private key file. It must
        // be the public key we wrote ourselves.
        expect(
          openssl([
            'pkey',
            '-in',
            '$name.pem',
            '-pubout',
            '-out',
            '$name.derived',
          ]),
          isTrue,
          reason: name,
        );
        expect(
          File(path('$name.derived')).readAsStringSync(),
          publicPem,
          reason: name,
        );
        // And it must accept our public key file as it is.
        expect(
          openssl(['pkey', '-pubin', '-in', '$name.pub', '-noout']),
          isTrue,
          reason: name,
        );
      }
    });
  }, skip: skipReason);

  group('OpenSSL HMAC and HKDF', () {
    // Lengths around the block of 128 bytes and the digest lengths, where
    // key handling and HKDF block counting change.
    const lengths = [0, 1, 47, 48, 63, 64, 127, 128, 129, 300];
    final random = Random(20261206);
    Uint8List bytes(int length) =>
        Uint8List.fromList(List.generate(length, (_) => random.nextInt(256)));

    for (final (name, digest, mac) in [
      ('HMAC-SHA-384', 'SHA384', HmacSha384.mac),
      ('HMAC-SHA-512', 'SHA512', HmacSha512.mac),
    ]) {
      test('$name gives the tags OpenSSL gives', () {
        for (final keyLength in lengths) {
          final key = bytes(keyLength);
          final message = bytes(keyLength * 3 + 5);
          write('message.bin', message);
          expect(
            opensslHex([
              'mac',
              '-digest',
              digest,
              '-macopt',
              'hexkey:${hexEncode(key)}',
              '-in',
              'message.bin',
              'HMAC',
            ]),
            hexEncode(mac(key, message)),
            reason: 'key of $keyLength bytes',
          );
        }
      });
    }

    for (final (name, digest, derive, maxLength) in [
      ('HKDF-SHA-384', 'SHA384', HkdfSha384.derive, HkdfSha384.maxLength),
      ('HKDF-SHA-512', 'SHA512', HkdfSha512.derive, HkdfSha512.maxLength),
    ]) {
      test('$name gives the keys OpenSSL gives', () {
        for (final length in [1, 32, 48, 64, 65, 1000, maxLength]) {
          final inputKeyMaterial = bytes(32 + length % 17);
          final salt = bytes(length % 50 + 1);
          final info = bytes(length % 23 + 1);
          expect(
            opensslHex([
              'kdf',
              '-keylen',
              '$length',
              '-kdfopt',
              'digest:$digest',
              '-kdfopt',
              'hexkey:${hexEncode(inputKeyMaterial)}',
              '-kdfopt',
              'hexsalt:${hexEncode(salt)}',
              '-kdfopt',
              'hexinfo:${hexEncode(info)}',
              'HKDF',
            ]),
            hexEncode(derive(inputKeyMaterial, length, salt: salt, info: info)),
            reason: '$length bytes',
          );
        }
      });
    }
  }, skip: hmacSkipReason);
}
