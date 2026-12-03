import 'dart:typed_data';

import 'params.dart';

/// A polynomial with [dsaN] coefficients in the range `[0, q)`.
///
/// Negative values are always stored as their residue modulo q. Products of
/// two residues stay below 2^46, which is exact both in the 64-bit integers
/// of the Dart VM and in the doubles that back integers on the web.
typedef DsaPolynomial = Int32List;

/// Primitive 512th root of unity modulo q (FIPS 204, section 2.5).
const int _rootOfUnity = 1753;

/// `256^-1 mod q`, the scaling factor of the inverse transform.
const int _inverseOf256 = 8347681;

/// Powers `1753^BitRev8(i) mod q` (FIPS 204, appendix B).
final Int32List _zetas = _buildZetas();

Int32List _buildZetas() {
  final powers = Int32List(dsaN);
  var power = 1;
  for (var exponent = 0; exponent < dsaN; exponent++) {
    powers[_reverseBits8(exponent)] = power;
    power = power * _rootOfUnity % dsaQ;
  }
  return powers;
}

int _reverseBits8(int value) {
  var reversed = 0;
  for (var bit = 0; bit < 8; bit++) {
    reversed |= ((value >> bit) & 1) << (7 - bit);
  }
  return reversed;
}

/// Replaces [w] with its number-theoretic transform (FIPS 204, algorithm 41)
/// and returns it.
DsaPolynomial dsaNtt(DsaPolynomial w) {
  var zetaIndex = 0;
  for (var length = 128; length >= 1; length >>= 1) {
    for (var start = 0; start < dsaN; start += 2 * length) {
      final zeta = _zetas[++zetaIndex];
      for (var j = start; j < start + length; j++) {
        final t = zeta * w[j + length] % dsaQ;
        w[j + length] = (w[j] - t + dsaQ) % dsaQ;
        w[j] = (w[j] + t) % dsaQ;
      }
    }
  }
  return w;
}

/// Replaces [w] with its inverse transform (FIPS 204, algorithm 42) and
/// returns it.
DsaPolynomial dsaInverseNtt(DsaPolynomial w) {
  var zetaIndex = dsaN;
  for (var length = 1; length < dsaN; length <<= 1) {
    for (var start = 0; start < dsaN; start += 2 * length) {
      final zeta = dsaQ - _zetas[--zetaIndex];
      for (var j = start; j < start + length; j++) {
        final t = w[j];
        w[j] = (t + w[j + length]) % dsaQ;
        w[j + length] = zeta * ((t - w[j + length] + dsaQ) % dsaQ) % dsaQ;
      }
    }
  }
  for (var i = 0; i < dsaN; i++) {
    w[i] = w[i] * _inverseOf256 % dsaQ;
  }
  return w;
}

/// Adds the coefficient-wise product of [a] and [b], both in the NTT domain,
/// to [accumulator] (FIPS 204, algorithm 45).
void dsaMultiplyAndAdd(
  DsaPolynomial accumulator,
  DsaPolynomial a,
  DsaPolynomial b,
) {
  for (var i = 0; i < dsaN; i++) {
    accumulator[i] = (accumulator[i] + a[i] * b[i]) % dsaQ;
  }
}

/// Returns the coefficient-wise product of [a] and [b], both in the NTT
/// domain.
DsaPolynomial dsaMultiply(DsaPolynomial a, DsaPolynomial b) {
  final product = DsaPolynomial(dsaN);
  for (var i = 0; i < dsaN; i++) {
    product[i] = a[i] * b[i] % dsaQ;
  }
  return product;
}

/// Maps the residue [value] to its representative in `(-q/2, q/2]`.
int dsaCentered(int value) => value > dsaQ >> 1 ? value - dsaQ : value;

/// Whether any coefficient of [w] has absolute value [bound] or more, taking
/// each residue as its centered representative.
bool dsaExceeds(DsaPolynomial w, int bound) {
  for (var i = 0; i < dsaN; i++) {
    final centered = dsaCentered(w[i]);
    if (centered >= bound || -centered >= bound) return true;
  }
  return false;
}
