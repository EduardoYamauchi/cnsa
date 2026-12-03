/// Rounding helpers of ML-DSA (FIPS 204, section 7.4).
///
/// Every function takes a residue in `[0, q)`.
library;

import 'params.dart';

const int _twoGamma2 = 2 * dsaGamma2;

/// Number of distinct high parts, `(q - 1) / (2 * gamma2)`.
const int _highPartCount = (dsaQ - 1) ~/ _twoGamma2;

/// The high part `t1` of [r] after dropping its [dsaD] low bits
/// (FIPS 204, algorithm 35).
int dsaPower2RoundHigh(int r) => (r - dsaPower2RoundLow(r)) >> dsaD;

/// The low part `t0` of [r], in the range `(-2^(d-1), 2^(d-1)]`
/// (FIPS 204, algorithm 35).
int dsaPower2RoundLow(int r) {
  final low = r & ((1 << dsaD) - 1);
  return low > (1 << (dsaD - 1)) ? low - (1 << dsaD) : low;
}

/// The high part of [r] with respect to `2 * gamma2`
/// (FIPS 204, algorithms 36 and 37).
int dsaHighBits(int r) {
  final low = _centeredLow(r);
  // The top bucket would hold only q - 1. It is merged into bucket 0 so that
  // the high part always fits in four bits.
  if (r - low == dsaQ - 1) return 0;
  return (r - low) ~/ _twoGamma2;
}

/// The low part of [r] with respect to `2 * gamma2`, in the range
/// `(-gamma2, gamma2]` (FIPS 204, algorithms 36 and 38).
int dsaLowBits(int r) {
  final low = _centeredLow(r);
  return r - low == dsaQ - 1 ? low - 1 : low;
}

/// Recovers the high part of a value from an approximation [r] of it and the
/// hint bit [hint] (FIPS 204, algorithm 40).
int dsaUseHint(int hint, int r) {
  final high = dsaHighBits(r);
  if (hint == 0) return high;
  return dsaLowBits(r) > 0
      ? (high + 1) % _highPartCount
      : (high + _highPartCount - 1) % _highPartCount;
}

int _centeredLow(int r) {
  final low = r % _twoGamma2;
  return low > dsaGamma2 ? low - _twoGamma2 : low;
}
