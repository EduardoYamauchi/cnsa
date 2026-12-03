/// Parameters of ML-KEM-1024 (FIPS 203, table 2).
///
/// CNSA 2.0 approves only this parameter set, so the values are compile-time
/// constants and no other set can be selected.
library;

/// Number of coefficients in a polynomial.
const int kemN = 256;

/// The prime modulus of the coefficient field.
const int kemQ = 3329;

/// Dimension of the module, which is the number of polynomials in a vector.
const int kemK = 4;

/// Width of the centered binomial distribution for secrets and noise.
///
/// ML-KEM-1024 uses the same value for both of its parameters eta1 and eta2.
const int kemEta = 2;

/// Bits kept per coefficient when compressing the vector `u`.
const int kemDu = 11;

/// Bits kept per coefficient when compressing the polynomial `v`.
const int kemDv = 5;

/// Length in bytes of a seed, a message and a shared secret.
const int kemSymmetricLength = 32;

/// Length in bytes of one polynomial encoded with 12 bits per coefficient.
const int kemPolynomialLength = 384;

/// Length in bytes of an encapsulation key.
const int kemEncapsulationKeyLength =
    kemPolynomialLength * kemK + kemSymmetricLength;

/// Length in bytes of the K-PKE decryption key inside a decapsulation key.
const int kemPkeDecryptionKeyLength = kemPolynomialLength * kemK;

/// Length in bytes of a decapsulation key.
const int kemDecapsulationKeyLength =
    kemPkeDecryptionKeyLength +
    kemEncapsulationKeyLength +
    2 * kemSymmetricLength;

/// Length in bytes of one compressed polynomial of the vector `u`.
const int kemCompressedULength = (kemN * kemDu) >> 3;

/// Length in bytes of the compressed polynomial `v`.
const int kemCompressedVLength = (kemN * kemDv) >> 3;

/// Length in bytes of a ciphertext.
const int kemCiphertextLength =
    kemCompressedULength * kemK + kemCompressedVLength;
