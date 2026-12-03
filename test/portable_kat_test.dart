// Known answers that run on every platform, the web included.
//
// The NIST ACVP conformance tests read vector files from disk, so they only
// run on the Dart VM. This test pins the SHA-384 digest of the output of
// every operation for fixed inputs. The digests were produced on the VM by
// `tool/print_portable_kat.dart`, where the ACVP tests pass, so a match here
// shows that JavaScript and WebAssembly builds compute the same bytes.

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/mlkem/ml_kem_internal.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

const _kemEncapsulationKey =
    'ec8591353599efde3506cc6f84e3287c2b2e1fa5d73851fe651c9f5abf2071ea'
    '794913c42340e485fa08e7760f0500a1';
const _kemDecapsulationKey =
    '3874e660c71702761356f94e084ecf5c44a3accff23e51f0315099ef187da8e0'
    '24cf35197d568c1ac7d46daf53da08b7';
const _kemCiphertext =
    '95a4bc1ea663c6b6cceea30d225337e4d775c6308b7ae4c02eeb4169fe8083bf'
    '4e7ff2e882c5e6a5e817252a2e810a43';
const _kemSharedSecret =
    '5859ce26d3c656398e424235e0b457b0e269b5b67b6ad72b0372b6fa14988f2d'
    'fcd23c01050bd62a7d8508a0eba4526b';
const _dsaPublicKey =
    '826fed357186e1439a60b6284eeb6191121d26e93ad574824aaa03b1ee01e959'
    'afab15b079bdec42de75b98bb72191d4';
const _dsaPrivateKey =
    'e14ee29ad71f30ffdccb9a746f3a8e7eb9bfc0d1ef87c605ab4dc1e4bb7120f1'
    '01da12be962aca6b99dfe064de4e005a';
const _dsaSignature =
    '9e2087fcbecdf4e2ae13000acd38678537441883df2f9b35b84d453358284639'
    'fab1686a7359d1a34a99f4ce1b4beba9';

String _digest(List<int> bytes) => hexEncode(Sha384.hash(bytes));

void main() {
  group('portable known answers', () {
    test('ML-KEM-1024', () {
      final keyPair = MlKem1024.keyPairFromSeed(pattern(64, 11));
      expect(_digest(keyPair.encapsulationKey), _kemEncapsulationKey);
      expect(_digest(keyPair.decapsulationKey), _kemDecapsulationKey);

      final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
        keyPair.encapsulationKey,
        pattern(32, 12),
      );
      expect(_digest(ciphertext), _kemCiphertext);
      expect(_digest(sharedSecret), _kemSharedSecret);
      expect(
        MlKem1024.decapsulate(keyPair.decapsulationKey, ciphertext),
        sharedSecret,
      );
    });

    test('ML-DSA-87', () {
      final keyPair = MlDsa87.keyPairFromSeed(pattern(32, 13));
      expect(_digest(keyPair.publicKey), _dsaPublicKey);
      expect(_digest(keyPair.privateKey), _dsaPrivateKey);

      final signature = MlDsa87.sign(
        keyPair.privateKey,
        pattern(100, 14),
        context: pattern(10, 15),
        deterministic: true,
      );
      expect(_digest(signature), _dsaSignature);
      expect(
        MlDsa87.verify(
          keyPair.publicKey,
          pattern(100, 14),
          signature,
          context: pattern(10, 15),
        ),
        isTrue,
      );
    });
  });
}
