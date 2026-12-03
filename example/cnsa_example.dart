// A signed and encrypted exchange using every algorithm in the package.
//
// Alice sends Bob a confidential message. Bob has a long-term ML-DSA-87
// signing key that Alice already trusts.
//
//   1. Bob creates a one-time ML-KEM-1024 key pair and signs its public half.
//   2. Alice checks the signature, encapsulates a shared secret and encrypts
//      her message with AES-256-GCM.
//   3. Bob decapsulates the secret and decrypts.
//
// Run with: dart run example/cnsa_example.dart

import 'dart:convert';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';

/// Domain separation label, so these signatures are useless anywhere else.
final Uint8List context = utf8.encode('cnsa-example/key-exchange/v1');

void main() {
  // Bob's long-term identity. Alice obtained bobIdentity.publicKey earlier
  // through a channel she trusts.
  final bobIdentity = MlDsa87.generateKeyPair();

  // 1. Bob: create a fresh KEM key pair and sign the encapsulation key.
  final bobKem = MlKem1024.generateKeyPair();
  final keySignature = MlDsa87.sign(
    bobIdentity.privateKey,
    bobKem.encapsulationKey,
    context: context,
  );

  // 2. Alice: refuse to continue unless the key really comes from Bob.
  final isFromBob = MlDsa87.verify(
    bobIdentity.publicKey,
    bobKem.encapsulationKey,
    keySignature,
    context: context,
  );
  if (!isFromBob) {
    throw StateError('The encapsulation key is not signed by Bob.');
  }

  final sent = MlKem1024.encapsulate(bobKem.encapsulationKey);
  final nonce = Aes256Gcm.generateNonce();
  // Binding the KEM ciphertext as associated data ties the message to this
  // exact exchange.
  final sealed = Aes256Gcm(sent.sharedSecret).seal(
    nonce: nonce,
    plaintext: utf8.encode('Meet me at the usual place.'),
    associatedData: sent.ciphertext,
  );

  // Alice sends sent.ciphertext, nonce and sealed to Bob.

  // 3. Bob: recover the secret and decrypt. A wrong secret makes open() throw
  // an AuthenticationException, which is how Bob learns something is off.
  final sharedSecret = MlKem1024.decapsulate(
    bobKem.decapsulationKey,
    sent.ciphertext,
  );
  final opened = Aes256Gcm(
    sharedSecret,
  ).open(nonce: nonce, ciphertext: sealed, associatedData: sent.ciphertext);

  print('Bob read: ${utf8.decode(opened)}');
  print('Transcript digest: ${_hex(Sha384.hash(sealed))}');
  print('');
  print('Sizes in bytes');
  print('  ML-KEM-1024 encapsulation key  ${bobKem.encapsulationKey.length}');
  print('  ML-KEM-1024 ciphertext         ${sent.ciphertext.length}');
  print('  ML-DSA-87 public key           ${bobIdentity.publicKey.length}');
  print('  ML-DSA-87 signature            ${keySignature.length}');
}

String _hex(List<int> bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
