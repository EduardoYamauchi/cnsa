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

void main() {
  final skipReason = _supports('ML-KEM-1024') && _supports('ML-DSA-87')
      ? null
      : 'needs the openssl command line tool, version 3.5 or later';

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
}
