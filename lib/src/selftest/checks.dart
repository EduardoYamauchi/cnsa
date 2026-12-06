import 'dart:typed_data';

import '../aes256_gcm.dart';
import '../errors.dart';
import '../hkdf.dart';
import '../hmac.dart';
import '../internal/bytes.dart';
import '../lms.dart';
import '../ml_dsa_87.dart';
import '../ml_kem_1024.dart';
import '../mlkem/ml_kem_internal.dart';
import '../self_test.dart';
import '../sha2.dart';

/// A check of the self-test. It returns whether the answer was the expected
/// one.
typedef SelfTestCheck = bool Function();

/// Runs [checks], a map from the name of each check to the check, and
/// reports one result for each.
///
/// A check that throws anything, an [Error] included, is reported as failed.
/// A self-test must be able to say that a device has no secure random number
/// generator, which Dart reports with an [UnsupportedError].
SelfTestReport runSelfTestChecks(Map<String, SelfTestCheck> checks) {
  final results = <SelfTestResult>[];
  for (final MapEntry(key: name, value: check) in checks.entries) {
    final watch = Stopwatch()..start();
    var passed = false;
    String? error;
    try {
      passed = check();
    } on Object catch (thrown) {
      error = thrown.toString();
    }
    results.add(
      SelfTestResult(
        name: name,
        passed: passed,
        elapsed: watch.elapsed,
        error: error,
      ),
    );
  }
  return SelfTestReport(results);
}

/// The checks of `CnsaSelfTest.run`, by name.
///
/// Where the answers come from:
///
/// - SHA-384 and SHA-512: the one-block example of FIPS 180-4.
/// - AES-256-GCM: test case 16 of the GCM specification of McGrew and Viega.
/// - LMS: test case 1 of RFC 9858, appendix A, without the HSS wrapper.
/// - HMAC-SHA-384: test case 2 of RFC 4231. HKDF-SHA-384: the inputs of
///   test case 1 of RFC 5869, which gives SHA-256 answers only, and 82
///   bytes of output computed by OpenSSL 3.6.5 (`openssl kdf ... HKDF`).
/// - ML-KEM-1024 and ML-DSA-87: computed by this package on the Dart VM at
///   a version that passes the NIST ACVP and Wycheproof vectors. Keys,
///   ciphertexts and signatures are compared through their SHA-384 digest
///   to keep this file short. The key and ciphertext digests are the ones
///   `test/portable_kat_test.dart` pins. The two shared secrets of ML-KEM
///   and the ML-DSA signature were also confirmed with OpenSSL 3.6, which
///   gives the same bytes for the same inputs.
final Map<String, SelfTestCheck> selfTestChecks = {
  'SHA-384': () => _hex(Sha384.hash(_abc)) == _sha384OfAbc,
  'SHA-512': () => _hex(Sha512.hash(_abc)) == _sha512OfAbc,
  'AES-256-GCM': _aes256Gcm,
  'ML-KEM-1024 key generation': _mlKemKeyGeneration,
  'ML-KEM-1024 encapsulation and decapsulation': _mlKemEncapsulation,
  'ML-DSA-87 key generation': _mlDsaKeyGeneration,
  'ML-DSA-87 signing and verification': _mlDsaSigning,
  'LMS verification': _lmsVerification,
  'HMAC-SHA-384 and HKDF-SHA-384': _hmacAndHkdf,
  'Secure random number generator': _secureRandom,
};

const List<int> _abc = [0x61, 0x62, 0x63];

const String _sha384OfAbc =
    'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed'
    '8086072ba1e7cc2358baeca134c825a7';

const String _sha512OfAbc =
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
    '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f';

const String _gcmKey =
    'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308';
const String _gcmNonce = 'cafebabefacedbaddecaf888';
const String _gcmAssociatedData = 'feedfacedeadbeeffeedfacedeadbeefabaddad2';
const String _gcmPlaintext =
    'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72'
    '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39';
const String _gcmSealed =
    '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa'
    '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
    '76fc6ece0f4e1768cddf8853bb2d551b';

const String _kemEncapsulationKeyDigest =
    'ec8591353599efde3506cc6f84e3287c2b2e1fa5d73851fe651c9f5abf2071ea'
    '794913c42340e485fa08e7760f0500a1';
const String _kemDecapsulationKeyDigest =
    '3874e660c71702761356f94e084ecf5c44a3accff23e51f0315099ef187da8e0'
    '24cf35197d568c1ac7d46daf53da08b7';
const String _kemCiphertextDigest =
    '95a4bc1ea663c6b6cceea30d225337e4d775c6308b7ae4c02eeb4169fe8083bf'
    '4e7ff2e882c5e6a5e817252a2e810a43';
const String _kemSharedSecret =
    '2340d5d01dbb784670c523182799cfc65f154e64836204f38d0184edea8cea18';

/// What decapsulation returns for the ciphertext with its first bit changed:
/// the implicit rejection value of FIPS 203.
const String _kemRejectionSecret =
    '7c1365a855871b30d5207c3782e686add52c454b9ebc573a6cb8ce9fce773671';

const String _dsaPublicKeyDigest =
    '826fed357186e1439a60b6284eeb6191121d26e93ad574824aaa03b1ee01e959'
    'afab15b079bdec42de75b98bb72191d4';
const String _dsaPrivateKeyDigest =
    'e14ee29ad71f30ffdccb9a746f3a8e7eb9bfc0d1ef87c605ab4dc1e4bb7120f1'
    '01da12be962aca6b99dfe064de4e005a';

/// The deterministic signature of [_dsaMessageSeed].
const String _dsaSignatureDigest =
    '8ad6762b91fed6ac6aa9fe921f66769e35b47fe70aab4ef41c79966e5c004881'
    '6c2bdfd2b3d6ec53718c524a2180e707';

/// Selects the signed message. With this one the rejection loop of FIPS 204
/// discards 23 attempts before it accepts one: 7 for the response, 15 for
/// the low bits of the commitment and 1 for the number of hints. A message
/// that is accepted at the first attempt would leave those paths unchecked.
const int _dsaMessageSeed = 142;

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

bool _aes256Gcm() {
  final cipher = Aes256Gcm(_bytes(_gcmKey));
  final nonce = _bytes(_gcmNonce);
  final associatedData = _bytes(_gcmAssociatedData);
  final sealed = cipher.seal(
    nonce: nonce,
    plaintext: _bytes(_gcmPlaintext),
    associatedData: associatedData,
  );
  if (_hex(sealed) != _gcmSealed) return false;

  final opened = cipher.open(
    nonce: nonce,
    ciphertext: sealed,
    associatedData: associatedData,
  );
  if (_hex(opened) != _gcmPlaintext) return false;

  // A changed tag must be refused.
  sealed[sealed.length - 1] ^= 1;
  try {
    cipher.open(
      nonce: nonce,
      ciphertext: sealed,
      associatedData: associatedData,
    );
    return false;
  } on AuthenticationException {
    return true;
  }
}

bool _mlKemKeyGeneration() {
  final keyPair = MlKem1024.keyPairFromSeed(_pattern(64, 11));
  return _digest(keyPair.encapsulationKey) == _kemEncapsulationKeyDigest &&
      _digest(keyPair.decapsulationKey) == _kemDecapsulationKeyDigest;
}

bool _mlKemEncapsulation() {
  final keyPair = MlKem1024.keyPairFromSeed(_pattern(64, 11));
  final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
    keyPair.encapsulationKey,
    _pattern(32, 12),
  );
  if (_digest(ciphertext) != _kemCiphertextDigest) return false;
  if (_hex(sharedSecret) != _kemSharedSecret) return false;

  final decapsulated = MlKem1024.decapsulate(
    keyPair.decapsulationKey,
    ciphertext,
  );
  if (_hex(decapsulated) != _kemSharedSecret) return false;

  // A changed ciphertext must give the implicit rejection value.
  ciphertext[0] ^= 1;
  final rejected = MlKem1024.decapsulate(keyPair.decapsulationKey, ciphertext);
  return _hex(rejected) == _kemRejectionSecret;
}

bool _mlDsaKeyGeneration() {
  final keyPair = MlDsa87.keyPairFromSeed(_pattern(32, 13));
  return _digest(keyPair.publicKey) == _dsaPublicKeyDigest &&
      _digest(keyPair.privateKey) == _dsaPrivateKeyDigest;
}

bool _mlDsaSigning() {
  final keyPair = MlDsa87.keyPairFromSeed(_pattern(32, 13));
  final message = _pattern(100, _dsaMessageSeed);
  final context = _pattern(10, 15);
  final signature = MlDsa87.sign(
    keyPair.privateKey,
    message,
    context: context,
    deterministic: true,
  );
  if (_digest(signature) != _dsaSignatureDigest) return false;

  bool verifies() =>
      MlDsa87.verify(keyPair.publicKey, message, signature, context: context);

  if (!verifies()) return false;

  // A changed signature must be refused.
  signature[100] ^= 1;
  return !verifies();
}

bool _lmsVerification() {
  final publicKey = _bytes(_lmsPublicKey);
  final message = _bytes(_lmsMessage);
  final signature = _bytes(_lmsSignature);
  if (!Lms.verify(publicKey, message, signature)) return false;

  // A changed signature must be refused.
  signature[20] ^= 1;
  return !Lms.verify(publicKey, message, signature);
}

bool _hmacAndHkdf() {
  const key = [0x4a, 0x65, 0x66, 0x65]; // 'Jefe'
  final message = 'what do ya want for nothing?'.codeUnits;
  final tag = HmacSha384.mac(key, message);
  if (_hex(tag) != _hmacSha384Tag) return false;
  if (!HmacSha384.verify(key, message, tag)) return false;

  // A changed tag must be refused.
  tag[47] ^= 1;
  if (HmacSha384.verify(key, message, tag)) return false;

  // 82 bytes take two blocks, so the block counter is exercised.
  final okm = HkdfSha384.derive(
    List.filled(22, 0x0b),
    82,
    salt: List.generate(13, (i) => i),
    info: List.generate(10, (i) => 0xf0 + i),
  );
  return _hex(okm) == _hkdfSha384Output;
}

const String _hmacSha384Tag =
    'af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e'
    '8e2240ca5e69e2c78b3239ecfab21649';

const String _hkdfSha384Output =
    '9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7'
    '48b6457763e4f0204fc5d95d1da3e62587b22eb8943d0fab6bb631a2fe9df1a6'
    '8c6ce5d56116a52005b3f122b88b39b7251f';

/// Two values of 32 bytes from the generator are equal with a probability
/// of 2^-256, so equal values mean the generator is broken.
bool _secureRandom() =>
    _hex(secureRandomBytes(32)) != _hex(secureRandomBytes(32));

/// The filler bytes of `test/support/hex.dart`.
Uint8List _pattern(int length, int seed) {
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    bytes[i] = (i * 131 + seed) & 0xff;
  }
  return bytes;
}

String _digest(List<int> bytes) => _hex(Sha384.hash(bytes));

String _hex(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}

Uint8List _bytes(String hex) {
  final bytes = Uint8List(hex.length >> 1);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(hex.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return bytes;
}
