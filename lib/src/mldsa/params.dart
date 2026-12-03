/// Parameters of ML-DSA-87 (FIPS 204, table 1).
///
/// CNSA 2.0 approves only this parameter set, so the values are compile-time
/// constants and no other set can be selected.
library;

/// Number of coefficients in a polynomial.
const int dsaN = 256;

/// The prime modulus of the coefficient field, `2^23 - 2^13 + 1`.
const int dsaQ = 8380417;

/// Number of low-order bits dropped from the public vector `t`.
const int dsaD = 13;

/// Number of non-zero coefficients in the challenge polynomial.
const int dsaTau = 60;

/// Length in bytes of the commitment hash, `lambda / 4` with `lambda = 256`.
const int dsaCommitmentHashLength = 64;

/// Coefficient range of the mask vector `y`.
const int dsaGamma1 = 1 << 19;

/// Low-order rounding range, `(q - 1) / 32`.
const int dsaGamma2 = (dsaQ - 1) >> 5;

/// Number of rows of the public matrix.
const int dsaK = 8;

/// Number of columns of the public matrix.
const int dsaL = 7;

/// Bound on the coefficients of the secret vectors.
const int dsaEta = 2;

/// Bound `tau * eta` on the coefficients of the challenge times a secret.
const int dsaBeta = dsaTau * dsaEta;

/// Maximum number of hint bits in a signature.
const int dsaOmega = 75;

/// Length in bytes of the seeds and of the randomizer `rnd`.
const int dsaSeedLength = 32;

/// Length in bytes of the public key hash `tr`, of the message representative
/// `mu` and of the private random seed.
const int dsaDigestLength = 64;

/// Bits per coefficient of the public vector `t1`.
const int dsaT1Bits = 10;

/// Bits per coefficient of the secret vectors `s1` and `s2`.
const int dsaEtaBits = 3;

/// Bits per coefficient of the response vector `z`.
const int dsaZBits = 20;

/// Bits per coefficient of the commitment `w1`.
const int dsaW1Bits = 4;

/// Length in bytes of a public key.
const int dsaPublicKeyLength = dsaSeedLength + dsaK * ((dsaN * dsaT1Bits) >> 3);

/// Length in bytes of a private key.
const int dsaPrivateKeyLength =
    2 * dsaSeedLength +
    dsaDigestLength +
    (dsaL + dsaK) * ((dsaN * dsaEtaBits) >> 3) +
    dsaK * ((dsaN * dsaD) >> 3);

/// Length in bytes of a signature.
const int dsaSignatureLength =
    dsaCommitmentHashLength + dsaL * ((dsaN * dsaZBits) >> 3) + dsaOmega + dsaK;
