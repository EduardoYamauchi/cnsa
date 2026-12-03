/// Rounding helpers of ML-DSA (FIPS 204, section 7.4).
///
/// Every function takes a residue in `[0, q)`. Most of them run on secret
/// values while signing, so they use shifts and masks where the standard
/// writes a division, and they do not branch on their input.
library;

import 'params.dart';

const int _twoGamma2 = 2 * dsaGamma2;

/// Number of distinct high parts, `(q - 1) / (2 * gamma2)`.
const int _highPartCount = 16;

/// The high part `t1` of [r] after dropping its [dsaD] low bits
/// (FIPS 204, algorithm 35).
int dsaPower2RoundHigh(int r) => (r - dsaPower2RoundLow(r)) >> dsaD;

/// The low part `t0` of [r], in the range `(-2^(d-1), 2^(d-1)]`
/// (FIPS 204, algorithm 35).
int dsaPower2RoundLow(int r) {
  final low = r & ((1 << dsaD) - 1);
  // 1 when the low bits are above 2^(d-1) and must wrap to a negative value.
  final wraps = (low + (1 << (dsaD - 1)) - 1) >> dsaD;
  return low - (wraps << dsaD);
}

/// The high part of [r] with respect to `2 * gamma2`
/// (FIPS 204, algorithms 36 and 37).
///
/// The top bucket would hold only q - 1. It is merged into bucket 0 so that
/// the high part always fits in four bits.
int dsaHighBits(int r) => _nearestBucket(r) & (_highPartCount - 1);

/// The low part of [r] with respect to `2 * gamma2`, in the range
/// `(-gamma2, gamma2]` (FIPS 204, algorithms 36 and 38).
int dsaLowBits(int r) {
  final bucket = _nearestBucket(r);
  // In the merged top bucket the distance is measured to q, not to q - 1.
  return r - bucket * _twoGamma2 - (bucket >> 4);
}

/// Recovers the high part of a value from an approximation [r] of it and the
/// hint bit [hint] (FIPS 204, algorithm 40).
///
/// Only verification calls this, on public values.
int dsaUseHint(int hint, int r) {
  final high = dsaHighBits(r);
  if (hint == 0) return high;
  return dsaLowBits(r) > 0
      ? (high + 1) & (_highPartCount - 1)
      : (high + _highPartCount - 1) & (_highPartCount - 1);
}

/// The index, from 0 to 16, of the multiple of `2 * gamma2` nearest to [r],
/// with a tie going to the lower multiple.
///
/// `2 * gamma2` is `2^7 * 4092`, and `1025 / 2^22` is just above `1 / 4092`.
/// So the result is `r / 2^7`, rounded up, times that constant, rounded to
/// the nearest integer. This is the computation of the Dilithium reference
/// implementation, and the tests compare it with the definition for every
/// residue.
int _nearestBucket(int r) => (((r + 127) >> 7) * 1025 + (1 << 21)) >> 22;
