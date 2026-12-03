import 'dart:typed_data';

import '../internal/keccak.dart';
import 'codec.dart';
import 'field.dart';
import 'ntt.dart';
import 'params.dart';

/// Expands the seed [rho] into the public matrix, already in the NTT domain
/// (FIPS 204, algorithm 32).
///
/// The entry in row `r` and column `s` is stored at index `r * l + s`.
List<DsaPolynomial> dsaExpandMatrix(Uint8List rho) => [
  for (var r = 0; r < dsaK; r++)
    for (var s = 0; s < dsaL; s++) _sampleUniform(rho, s, r),
];

/// Samples a uniformly random polynomial in the NTT domain by rejection
/// sampling from SHAKE128 (FIPS 204, algorithm 30).
DsaPolynomial _sampleUniform(Uint8List rho, int column, int row) {
  final xof = KeccakSponge.shake128()
    ..absorb(rho)
    ..absorb([column, row]);
  final a = DsaPolynomial(dsaN);
  var count = 0;
  while (count < dsaN) {
    // One SHAKE128 block holds 56 candidate triples.
    final block = xof.squeeze(168);
    for (var offset = 0; offset < 168 && count < dsaN; offset += 3) {
      // A 23-bit little-endian integer, accepted when it is below q
      // (FIPS 204, algorithm 14).
      final candidate =
          block[offset] |
          (block[offset + 1] << 8) |
          ((block[offset + 2] & 0x7f) << 16);
      if (candidate < dsaQ) a[count++] = candidate;
    }
  }
  return a;
}

/// Expands the seed [rhoPrime] into the secret vectors `s1` and `s2`, with
/// coefficients in `[-eta, eta]` (FIPS 204, algorithm 33).
(List<DsaPolynomial>, List<DsaPolynomial>) dsaExpandSecrets(
  Uint8List rhoPrime,
) => (
  [for (var r = 0; r < dsaL; r++) _sampleBounded(rhoPrime, r)],
  [for (var r = 0; r < dsaK; r++) _sampleBounded(rhoPrime, dsaL + r)],
);

/// Samples a polynomial with coefficients in `[-eta, eta]` by rejection
/// sampling from SHAKE256 (FIPS 204, algorithm 31).
DsaPolynomial _sampleBounded(Uint8List rhoPrime, int nonce) {
  final xof = KeccakSponge.shake256()
    ..absorb(rhoPrime)
    ..absorb([nonce & 0xff, nonce >> 8]);
  final a = DsaPolynomial(dsaN);
  var count = 0;
  while (count < dsaN) {
    final block = xof.squeeze(136);
    for (var offset = 0; offset < 136 && count < dsaN; offset++) {
      final low = block[offset] & 0x0f;
      final high = block[offset] >> 4;
      if (low < 15) a[count++] = _coefficientFromHalfByte(low);
      if (high < 15 && count < dsaN) {
        a[count++] = _coefficientFromHalfByte(high);
      }
    }
  }
  return a;
}

/// Maps a half byte below 15 to the residue of `eta - (b mod 5)`, with
/// eta = 2 (FIPS 204, algorithm 15).
int _coefficientFromHalfByte(int b) {
  // (b * 205) >> 10 is floor(b / 5) for every b below 15.
  final remainder = b - ((b * 205) >> 10) * 5;
  return dsaFromSigned(dsaEta - remainder);
}

/// Expands the seed [rho] into the mask vector `y`, with coefficients in
/// `(-gamma1, gamma1]` (FIPS 204, algorithm 34).
///
/// [counter] is the value `kappa` of the signing loop.
List<DsaPolynomial> dsaExpandMask(Uint8List rho, int counter) => [
  for (var r = 0; r < dsaL; r++)
    dsaDecodeMask(
      shake256([
        rho,
        [(counter + r) & 0xff, (counter + r) >> 8],
      ], (dsaN * dsaZBits) >> 3),
    ),
];

/// Derives the challenge polynomial from the commitment hash
/// (FIPS 204, algorithm 29).
///
/// The result has exactly [dsaTau] coefficients equal to 1 or -1 and all
/// others equal to 0.
DsaPolynomial dsaSampleInBall(Uint8List commitmentHash) {
  final xof = KeccakSponge.shake256()..absorb(commitmentHash);
  final signs = xof.squeeze(8);
  final c = DsaPolynomial(dsaN);
  for (var i = dsaN - dsaTau; i < dsaN; i++) {
    int j;
    do {
      j = xof.squeeze(1)[0];
    } while (j > i);
    c[i] = c[j];
    final signIndex = i + dsaTau - dsaN;
    final negative = (signs[signIndex >> 3] >> (signIndex & 7)) & 1;
    c[j] = negative == 1 ? dsaQ - 1 : 1;
  }
  return c;
}
