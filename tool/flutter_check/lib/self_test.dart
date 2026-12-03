// A self-test of package:cnsa that uses only its public API.
//
// It starts with the self-test the package ships, `CnsaSelfTest.run()`.
// Then it adds what only this app checks: known answers for the key files,
// and every algorithm with fresh randomness from the device.
//
// The expected values were computed on the Dart VM on macOS. The same code
// then runs inside a Flutter app on iOS and Android and must reproduce them.

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

/// The outcome of one check.
typedef CheckResult = ({String name, bool passed, String detail});

/// RFC 9858, appendix A, test case 1: LMS with SHA-256/192. The four bytes
/// of the HSS wrapper are removed from the public key and the signature.
const String _lmsPublicKey =
    '0000000a00000008202122232425262728292a2b2c2d2e2f2c571450aed99cfb'
    '4f4ac285da14882796618314508b12d2';
const String _lmsMessage =
    '54657374206d65737361676520666f72205348413235362d3139320a';
const String _lmsSignature =
    '00000005000000080b5040a18c1b5cabcbc85b047402ec6294a30dd8da8fc3da'
    'e13b9f0875f09361dc77fcc4481ea463c073716249719193614b835b4694c059'
    'f12d3aedd34f3db93f3580fb88743b8b3d0648c0537b7a50e433d7ea9d6672ff'
    'fc5f42770feab4f98eb3f3b23fd2061e4d0b38f832860ae76673ad1a1a52a900'
    '5dcf1bfb56fe16ff723627612f9a48f790f3c47a67f870b81e919d99919c8db4'
    '8168838cece0abfb683da48b9209868be8ec10c63d8bf80d36498dfc205dc45d'
    '0dd870572d6d8f1d90177cf5137b8bbf7bcb67a46f86f26cfa5a44cbcaa4e18d'
    'a099a98b0b3f96d5ac8ac375d8da2a7c248004ba11d7ac775b9218359cddab4c'
    'f8ccc6d54cb7e1b35a36ddc9265c087063d2fc6742a7177876476a324b03295b'
    'fed99f2eaf1f38970583c1b2b616aad0f31cd7a4b1bb0a51e477e94a01bbb4d6'
    'f8866e2528a159df3d6ce244d2b6518d1f0212285a3c2d4a927054a1e1620b5b'
    '02aab0c8c10ed48ae518ea73cba81fcfff88bff461dac51e7ab4ca75f47a6259'
    'd24820b9995792d139f61ae2a8186ae4e3c9bfe0af2cc717f424f41aa67f03fa'
    'edb0665115f2067a46843a4cbbd297d5e83bc1aafc18d1d03b3d894e8595a652'
    '6073f02ab0f08b99fd9eb208b59ff6317e5545e6f9ad5f9c183abd043d5acd6e'
    'b2dd4da3f02dbc3167b468720a4b8b92ddfe7960998bb7a0ecf2a26a37598299'
    '413f7b2aecd39a30cec527b4d9710c4473639022451f50d01c0457125da0fa44'
    '29c07dad859c846cbbd93ab5b91b01bc770b089cfede6f651e86dd7c15989c8b'
    '5321dea9ca608c71fd862323072b827cee7a7e28e4e2b999647233c3456944bb'
    '7aef9187c96b3f5b79fb98bc76c3574dd06f0e95685e5b3aef3a54c4155fe3ad'
    '817749629c30adbe897c4f4454c86c490000000ae9ca10eaa811b22ae07fb195'
    'e3590a334ea64209942fbae338d19f152182c807d3c40b189d3fcbea942f4468'
    '2439b191332d33ae0b761a2a8f984b56b2ac2fd4ab08223a69ed1f7719c7aa7e'
    '9eee96504b0e60c6bb5c942d695f0493eb25f80a5871cffd131d0e04ffe5065b'
    'c7875e82d34b40b69dd9f3c1';

/// SHA-384 digests of deterministic outputs, computed on the Dart VM.
const Map<String, String> expectedDigests = {
  'sha384 of abc':
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
  'sha512 of abc':
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
  'ml-kem encapsulation key':
      'ba4b4110e076430953ec80eb6e2f6f05b4f32a5a6d1982993b44f9a4b7336442d53cefc88026849976768b3b593ec2f0',
  'ml-kem decapsulation key':
      'eb52e415ed690b7621d962e8952573b3a24d03f188d3113013ab71a4c5db1f0ea127bcfa8ffdd183acd3edd7e575850f',
  'ml-kem private key pem':
      '89593e44f2856c38ae76e6fb9c380352cf7d26743de85cd6433d3aee112e2a863aa290fd6d6b81cff60aebfb3f0098a0',
  'ml-dsa public key':
      '57a8bdb8699c4db011830200874c10c134673783ba0a2b166bd32f1e780328162b7a84e6dcb43709b1851efbf9fd34ea',
  'ml-dsa private key':
      '3b07ffb57aef750348c94261d0c1685b65c48d80aa858d723a9490b245af86e75c057d494db0c1aaa739cd72042fbdd2',
  'ml-dsa deterministic signature':
      '097d1eef31767345279c634be1532ef2f6c692e9dd4cd8226b701dccc9d3e8ce294d44e5e8a8788fd12de89bd91a4440',
  'ml-dsa public key pem':
      'c6e447add523a587431a46abaeccb7702402acbe49c5feec13d2f10de1e43aca28d5d747db220b7e53ca27a79f242612',
  'aes-256-gcm sealed message':
      '92e65d29459792a74f4b78a9ec8910ae69bf820719e5a38d7816b620450b06c2c400486ae26dbc431e74f7065f017802',
};

Uint8List _hex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

String _toHex(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

String _digest(List<int> bytes) => _toHex(Sha384.hash(bytes));

Uint8List _counting(int length, [int start = 0]) =>
    Uint8List.fromList([for (var i = 0; i < length; i++) (start + i) & 0xff]);

/// Computes every deterministic value the self-test compares.
Map<String, String> computeDigests() {
  final kem = MlKem1024.keyPairFromSeed(_counting(64));
  final dsa = MlDsa87.keyPairFromSeed(_counting(32));
  final message = _counting(100, 7);
  final cipher = Aes256Gcm(_counting(32, 1));
  return {
    'sha384 of abc': _toHex(Sha384.hash('abc'.codeUnits)),
    'sha512 of abc': _toHex(Sha512.hash('abc'.codeUnits)),
    'ml-kem encapsulation key': _digest(kem.encapsulationKey),
    'ml-kem decapsulation key': _digest(kem.decapsulationKey),
    'ml-kem private key pem': _digest(
      MlKem1024KeyCodec.privateKeyToPem(kem).codeUnits,
    ),
    'ml-dsa public key': _digest(dsa.publicKey),
    'ml-dsa private key': _digest(dsa.privateKey),
    'ml-dsa deterministic signature': _digest(
      MlDsa87.sign(dsa.privateKey, message, deterministic: true),
    ),
    'ml-dsa public key pem': _digest(
      MlDsa87KeyCodec.publicKeyToPem(dsa.publicKey).codeUnits,
    ),
    'aes-256-gcm sealed message': _digest(
      cipher.seal(
        nonce: _counting(12, 3),
        plaintext: message,
        associatedData: _counting(20, 9),
      ),
    ),
  };
}

/// Runs every check and returns one result per check.
List<CheckResult> runSelfTest() {
  final results = <CheckResult>[];
  void check(String name, bool Function() body) {
    final watch = Stopwatch()..start();
    bool passed;
    String detail;
    try {
      passed = body();
      detail = '${watch.elapsedMilliseconds} ms';
    } on Object catch (error) {
      passed = false;
      detail = error.toString();
    }
    results.add((name: name, passed: passed, detail: detail));
  }

  for (final result in CnsaSelfTest.run().results) {
    results.add((
      name: 'package self-test: ${result.name}',
      passed: result.passed,
      detail: result.error ?? '${result.elapsed.inMilliseconds} ms',
    ));
  }

  final digests = computeDigests();
  for (final MapEntry(key: name, value: expected) in expectedDigests.entries) {
    check('known answer: $name', () => digests[name] == expected);
  }

  check('ML-KEM-1024 round trip with fresh randomness', () {
    final receiver = MlKem1024.generateKeyPair();
    final other = MlKem1024.generateKeyPair();
    final sent = MlKem1024.encapsulate(receiver.encapsulationKey);
    final received = MlKem1024.decapsulate(
      receiver.decapsulationKey,
      sent.ciphertext,
    );
    return _toHex(received) == _toHex(sent.sharedSecret) &&
        _toHex(receiver.encapsulationKey) != _toHex(other.encapsulationKey);
  });

  check('ML-KEM-1024 rejects a tampered ciphertext implicitly', () {
    final receiver = MlKem1024.generateKeyPair();
    final sent = MlKem1024.encapsulate(receiver.encapsulationKey);
    sent.ciphertext[0] ^= 1;
    final received = MlKem1024.decapsulate(
      receiver.decapsulationKey,
      sent.ciphertext,
    );
    return _toHex(received) != _toHex(sent.sharedSecret);
  });

  check('ML-DSA-87 hedged signature verifies and a changed one does not', () {
    final keyPair = MlDsa87.generateKeyPair();
    final message = _counting(64, 5);
    final signature = MlDsa87.sign(keyPair.privateKey, message);
    final valid = MlDsa87.verify(keyPair.publicKey, message, signature);
    signature[10] ^= 1;
    return valid && !MlDsa87.verify(keyPair.publicKey, message, signature);
  });

  check('AES-256-GCM opens what it sealed and refuses a changed tag', () {
    final cipher = Aes256Gcm(Aes256Gcm.generateKey());
    final nonce = Aes256Gcm.generateNonce();
    final plaintext = _counting(1000, 2);
    final sealed = cipher.seal(nonce: nonce, plaintext: plaintext);
    final opened = cipher.open(nonce: nonce, ciphertext: sealed);
    sealed[sealed.length - 1] ^= 1;
    try {
      cipher.open(nonce: nonce, ciphertext: sealed);
      return false;
    } on AuthenticationException {
      return _toHex(opened) == _toHex(plaintext);
    }
  });

  check('LMS verifies the test case of RFC 9858 and refuses a changed one', () {
    final publicKey = _hex(_lmsPublicKey);
    final message = _hex(_lmsMessage);
    final signature = _hex(_lmsSignature);
    final valid = Lms.verify(publicKey, message, signature);
    signature[20] ^= 1;
    return valid && !Lms.verify(publicKey, message, signature);
  });

  check('key files round trip through PEM', () {
    final kem = MlKem1024.generateKeyPair();
    final dsa = MlDsa87.generateKeyPair();
    final restoredKem = MlKem1024KeyCodec.privateKeyFromPem(
      MlKem1024KeyCodec.privateKeyToPem(kem),
    );
    final restoredDsa = MlDsa87KeyCodec.privateKeyFromPem(
      MlDsa87KeyCodec.privateKeyToPem(dsa),
    );
    return _toHex(restoredKem.decapsulationKey) ==
            _toHex(kem.decapsulationKey) &&
        _toHex(restoredDsa.privateKey) == _toHex(dsa.privateKey);
  });

  return results;
}
