import 'dart:typed_data';

import '../internal/bytes.dart';
import '../internal/keccak.dart';
import 'codec.dart';
import 'field.dart';
import 'ntt.dart';
import 'params.dart';
import 'rounding.dart';
import 'sampling.dart';

/// The deterministic core of ML-DSA-87 (FIPS 204, section 6).
///
/// Every function here takes its randomness as an argument. That makes the
/// algorithms testable against known answers. Applications must use the
/// public `MlDsa87` API, which supplies fresh secure randomness and formats
/// the message as the standard requires.
abstract final class MlDsaInternal {
  /// Derives a key pair from the 32-byte seed [xi] (FIPS 204, algorithm 6).
  ///
  /// Returns the public key and the private key.
  static (Uint8List, Uint8List) generateKeyPair(Uint8List xi) {
    final expanded = shake256([
      xi,
      const [dsaK, dsaL],
    ], 128);
    final rho = Uint8List.sublistView(expanded, 0, 32);
    final rhoPrime = Uint8List.sublistView(expanded, 32, 96);
    final signingSeed = Uint8List.sublistView(expanded, 96, 128);

    final (s1, s2) = dsaExpandSecrets(rhoPrime);
    final (t1, t0) = _publicVector(rho, s1, s2);

    final publicKey = dsaEncodePublicKey(rho, t1);
    final privateKey = dsaEncodePrivateKey(
      rho: rho,
      signingSeed: signingSeed,
      publicKeyHash: publicKeyHash(publicKey),
      s1: s1,
      s2: s2,
      t0: t0,
    );
    return (publicKey, privateKey);
  }

  /// Recomputes the public key that belongs to the decoded private [key].
  ///
  /// Returns `null` when the parts of the private key do not fit together:
  /// the stored low part of `t` or the stored public key hash differs from
  /// the value the secret vectors determine. A key made by key generation
  /// always passes.
  static Uint8List? publicKeyOf(DsaPrivateKey key) {
    final (t1, t0) = _publicVector(key.rho, key.s1, key.s2);
    var difference = 0;
    for (var i = 0; i < dsaK; i++) {
      for (var j = 0; j < dsaN; j++) {
        difference |= t0[i][j] ^ key.t0[i][j];
      }
    }
    final publicKey = dsaEncodePublicKey(key.rho, t1);
    final hashMatches = constantTimeEquals(
      publicKeyHash(publicKey),
      key.publicKeyHash,
    );
    return difference == 0 && hashMatches ? publicKey : null;
  }

  /// Computes `t = A * s1 + s2` and splits each coefficient into a public
  /// high part and a private low part (FIPS 204, algorithm 6, lines 5 to 6).
  static (List<DsaPolynomial>, List<DsaPolynomial>) _publicVector(
    Uint8List rho,
    List<DsaPolynomial> s1,
    List<DsaPolynomial> s2,
  ) {
    final matrix = dsaExpandMatrix(rho);
    final s1Hat = [for (final s in s1) dsaNtt(DsaPolynomial.fromList(s))];
    final t1 = <DsaPolynomial>[];
    final t0 = <DsaPolynomial>[];
    for (var i = 0; i < dsaK; i++) {
      final t = _matrixRowTimes(matrix, i, s1Hat);
      final high = DsaPolynomial(dsaN);
      final low = DsaPolynomial(dsaN);
      for (var j = 0; j < dsaN; j++) {
        final coefficient = dsaNormalize(t[j] + s2[i][j]);
        high[j] = dsaPower2RoundHigh(coefficient);
        low[j] = dsaFromSigned(dsaPower2RoundLow(coefficient));
      }
      t1.add(high);
      t0.add(low);
    }
    return (t1, t0);
  }

  /// The 64-byte hash `tr` of [publicKey] that binds signatures to the key.
  static Uint8List publicKeyHash(Uint8List publicKey) =>
      shake256([publicKey], dsaDigestLength);

  /// The 64-byte message representative `mu` for a public key hash and a
  /// formatted message given as a list of [messageParts].
  static Uint8List messageRepresentative(
    Uint8List publicKeyHash,
    List<List<int>> messageParts,
  ) => shake256([publicKeyHash, ...messageParts], dsaDigestLength);

  /// Signs the message representative [mu] with a decoded private [key] and
  /// the 32-byte randomizer [randomizer] (FIPS 204, algorithm 7).
  ///
  /// The signature is found by rejection sampling: candidates are generated
  /// until one leaks nothing about the private key. ML-DSA-87 needs about
  /// four attempts on average.
  static Uint8List sign(DsaPrivateKey key, Uint8List mu, Uint8List randomizer) {
    final matrix = dsaExpandMatrix(key.rho);
    final s1Hat = [for (final s in key.s1) dsaNtt(DsaPolynomial.fromList(s))];
    final s2Hat = [for (final s in key.s2) dsaNtt(DsaPolynomial.fromList(s))];
    final t0Hat = [for (final t in key.t0) dsaNtt(DsaPolynomial.fromList(t))];
    final maskSeed = shake256([key.signingSeed, randomizer, mu], 64);

    for (var counter = 0; ; counter += dsaL) {
      final y = dsaExpandMask(maskSeed, counter);
      final yHat = [for (final p in y) dsaNtt(DsaPolynomial.fromList(p))];

      // Commitment w = A * y, published only through its high bits.
      final w = [
        for (var i = 0; i < dsaK; i++) _matrixRowTimes(matrix, i, yHat),
      ];
      final w1 = [
        for (final p in w)
          DsaPolynomial.fromList([for (final c in p) dsaHighBits(c)]),
      ];
      final commitmentHash = shake256([
        mu,
        dsaEncodeW1(w1),
      ], dsaCommitmentHashLength);
      final cHat = dsaNtt(dsaSampleInBall(commitmentHash));

      // Response z = y + c * s1. Reject it if it could reveal s1.
      final z = <DsaPolynomial>[];
      var rejected = false;
      for (var i = 0; i < dsaL && !rejected; i++) {
        final zi = dsaInverseNtt(dsaMultiply(cHat, s1Hat[i]));
        for (var j = 0; j < dsaN; j++) {
          zi[j] = dsaNormalize(zi[j] + y[i][j]);
        }
        rejected = dsaExceeds(zi, dsaGamma1 - dsaBeta);
        z.add(zi);
      }
      if (rejected) continue;

      // The verifier recomputes the high bits of w - c * s2 without knowing
      // s2, so they must not depend on the low bits. Hints then correct for
      // the missing c * t0 term.
      final hints = <Uint8List>[];
      var hintCount = 0;
      for (var i = 0; i < dsaK && !rejected; i++) {
        final cs2 = dsaInverseNtt(dsaMultiply(cHat, s2Hat[i]));
        final ct0 = dsaInverseNtt(dsaMultiply(cHat, t0Hat[i]));
        if (dsaExceeds(ct0, dsaGamma2)) {
          rejected = true;
          break;
        }
        final polynomialHints = Uint8List(dsaN);
        for (var j = 0; j < dsaN; j++) {
          final r = dsaNormalize(w[i][j] - cs2[j] + dsaQ);
          final low = dsaFromSigned(dsaLowBits(r));
          if (dsaMagnitude(low) >= dsaGamma2 - dsaBeta) {
            rejected = true;
            break;
          }
          if (dsaHighBits(r) != dsaHighBits(dsaNormalize(r + ct0[j]))) {
            polynomialHints[j] = 1;
            hintCount++;
          }
        }
        hints.add(polynomialHints);
      }
      if (rejected || hintCount > dsaOmega) continue;

      return dsaEncodeSignature(commitmentHash, z, hints);
    }
  }

  /// Verifies [signature] over the message representative [mu]
  /// (FIPS 204, algorithm 8).
  ///
  /// [publicKey] must be [dsaPublicKeyLength] bytes long. A signature of the
  /// wrong length is reported as invalid.
  static bool verify(Uint8List publicKey, Uint8List mu, Uint8List signature) {
    if (signature.length != dsaSignatureLength) return false;
    final decoded = DsaSignature.tryDecode(signature);
    if (decoded == null) return false;
    for (final polynomial in decoded.z) {
      if (dsaExceeds(polynomial, dsaGamma1 - dsaBeta)) return false;
    }

    final rho = Uint8List.sublistView(publicKey, 0, dsaSeedLength);
    final matrix = dsaExpandMatrix(rho);
    final cHat = dsaNtt(dsaSampleInBall(decoded.commitmentHash));
    final zHat = [for (final p in decoded.z) dsaNtt(p)];

    // Recompute the commitment as A * z - c * t1 * 2^d and repair its high
    // bits with the hints.
    final w1 = <DsaPolynomial>[];
    for (var i = 0; i < dsaK; i++) {
      final t1 = dsaDecodeT1(publicKey, i);
      for (var j = 0; j < dsaN; j++) {
        t1[j] <<= dsaD;
      }
      final ct1 = dsaMultiply(cHat, dsaNtt(t1));
      final approximation = DsaPolynomial(dsaN);
      for (var j = 0; j < dsaL; j++) {
        dsaMultiplyAndAdd(approximation, matrix[i * dsaL + j], zHat[j]);
      }
      for (var j = 0; j < dsaN; j++) {
        approximation[j] = dsaNormalize(approximation[j] - ct1[j] + dsaQ);
      }
      dsaInverseNtt(approximation);
      for (var j = 0; j < dsaN; j++) {
        approximation[j] = dsaUseHint(decoded.hints[i][j], approximation[j]);
      }
      w1.add(approximation);
    }

    final expected = shake256([mu, dsaEncodeW1(w1)], dsaCommitmentHashLength);
    return constantTimeEquals(decoded.commitmentHash, expected);
  }

  /// Returns row [row] of the matrix times [vectorHat], transformed back out
  /// of the NTT domain.
  static DsaPolynomial _matrixRowTimes(
    List<DsaPolynomial> matrix,
    int row,
    List<DsaPolynomial> vectorHat,
  ) {
    final product = DsaPolynomial(dsaN);
    for (var j = 0; j < dsaL; j++) {
      dsaMultiplyAndAdd(product, matrix[row * dsaL + j], vectorHat[j]);
    }
    return dsaInverseNtt(product);
  }
}
