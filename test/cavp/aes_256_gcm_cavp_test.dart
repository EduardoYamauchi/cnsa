@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

/// The vectors of the NIST Cryptographic Algorithm Validation Program for
/// AES-256-GCM with a 96-bit nonce and a 128-bit tag.
void main() {
  final encryption = loadCavpGroups('aes_256_gcm_encrypt.json');
  final decryption = loadCavpGroups('aes_256_gcm_decrypt.json');
  if (encryption == null || decryption == null) {
    test('CAVP AES-256-GCM', () {}, skip: missingCavpVectors);
    return;
  }

  Uint8List field(AcvpCase testCase, String name) =>
      hexDecode(testCase[name]! as String);

  Uint8List sealedOf(AcvpCase testCase) =>
      hexDecode('${testCase['ct']}${testCase['tag']}');

  String describe(AcvpGroup group, AcvpCase testCase) =>
      'plaintext of ${group['ptLen']} bits, associated data of '
      '${group['aadLen']} bits, count ${testCase['count']}';

  void expectSupported(AcvpGroup group) {
    expect(group['keyLen'], 256);
    expect(group['ivLen'], 96);
    expect(group['tagLen'], 128);
  }

  test('CAVP AES-256-GCM encryption', () {
    var cases = 0;
    for (final group in encryption) {
      expectSupported(group);
      for (final testCase in casesOf(group)) {
        final reason = describe(group, testCase);
        final cipher = Aes256Gcm(field(testCase, 'key'));
        final nonce = field(testCase, 'iv');
        final plaintext = field(testCase, 'pt');
        final associatedData = field(testCase, 'aad');

        final sealed = cipher.seal(
          nonce: nonce,
          plaintext: plaintext,
          associatedData: associatedData,
        );
        expect(sealed, sealedOf(testCase), reason: reason);

        final opened = cipher.open(
          nonce: nonce,
          ciphertext: sealed,
          associatedData: associatedData,
        );
        expect(opened, plaintext, reason: reason);
        cases++;
      }
    }
    expect(cases, 375);
  });

  test('CAVP AES-256-GCM decryption', () {
    var accepted = 0;
    var rejected = 0;
    for (final group in decryption) {
      expectSupported(group);
      for (final testCase in casesOf(group)) {
        final reason = describe(group, testCase);
        final cipher = Aes256Gcm(field(testCase, 'key'));

        Uint8List open() => cipher.open(
          nonce: field(testCase, 'iv'),
          ciphertext: sealedOf(testCase),
          associatedData: field(testCase, 'aad'),
        );

        if (testCase['fail'] == true) {
          expect(testCase.containsKey('pt'), isFalse, reason: reason);
          expect(open, throwsA(isA<AuthenticationException>()), reason: reason);
          rejected++;
        } else {
          expect(open(), field(testCase, 'pt'), reason: reason);
          accepted++;
        }
      }
    }
    expect(accepted, 184);
    expect(rejected, 191);
  });
}
