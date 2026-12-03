import 'dart:typed_data';

import '../internal/keccak.dart';
import 'codec.dart';
import 'field.dart';
import 'ntt.dart';
import 'params.dart';

/// K-PKE, the public-key encryption scheme inside ML-KEM (FIPS 203,
/// section 5).
///
/// K-PKE is not secure on its own. It only resists passive attackers and must
/// never be exposed directly. ML-KEM wraps it to obtain a KEM that also
/// resists chosen-ciphertext attacks.
abstract final class KPke {
  /// Derives a key pair from the 32-byte seed [d] (FIPS 203, algorithm 13).
  ///
  /// Returns the encryption key and the decryption key.
  static (Uint8List, Uint8List) generateKeyPair(Uint8List d) {
    final expanded = sha3Hash512([
      d,
      const [kemK],
    ]);
    final rho = Uint8List.sublistView(expanded, 0, 32);
    final sigma = Uint8List.sublistView(expanded, 32, 64);

    final matrix = _sampleMatrix(rho);
    final secret = <KemPolynomial>[
      for (var i = 0; i < kemK; i++) _toNtt(_sampleNoise(sigma, i)),
    ];
    final error = <KemPolynomial>[
      for (var i = 0; i < kemK; i++) _toNtt(_sampleNoise(sigma, kemK + i)),
    ];

    // t = A * s + e, computed entirely in the NTT domain.
    final encryptionKey = Uint8List(kemEncapsulationKeyLength);
    final decryptionKey = Uint8List(kemPkeDecryptionKeyLength);
    for (var i = 0; i < kemK; i++) {
      final t = error[i];
      for (var j = 0; j < kemK; j++) {
        kemMultiplyAndAdd(t, matrix[i * kemK + j], secret[j]);
      }
      kemByteEncode(t, 12, encryptionKey, i * kemPolynomialLength);
      kemByteEncode(secret[i], 12, decryptionKey, i * kemPolynomialLength);
    }
    encryptionKey.setRange(
      kemPkeDecryptionKeyLength,
      encryptionKey.length,
      rho,
    );
    return (encryptionKey, decryptionKey);
  }

  /// Encrypts the 32-byte [message] under [encryptionKey] using the 32 bytes
  /// of [randomness] (FIPS 203, algorithm 14).
  ///
  /// The caller must have validated [encryptionKey].
  static Uint8List encrypt(
    Uint8List encryptionKey,
    Uint8List message,
    Uint8List randomness,
  ) {
    final t = <KemPolynomial>[
      for (var i = 0; i < kemK; i++)
        _decodeReduced(encryptionKey, i * kemPolynomialLength),
    ];
    final rho = Uint8List.sublistView(encryptionKey, kemPkeDecryptionKeyLength);
    final matrix = _sampleMatrix(rho);

    final y = <KemPolynomial>[
      for (var i = 0; i < kemK; i++) _toNtt(_sampleNoise(randomness, i)),
    ];

    final ciphertext = Uint8List(kemCiphertextLength);

    // u = A^T * y + e1
    for (var i = 0; i < kemK; i++) {
      final u = KemPolynomial(kemN);
      for (var j = 0; j < kemK; j++) {
        kemMultiplyAndAdd(u, matrix[j * kemK + i], y[j]);
      }
      kemInverseNtt(u);
      kemAdd(u, _sampleNoise(randomness, kemK + i));
      kemCompress(u, kemDu);
      kemByteEncode(u, kemDu, ciphertext, i * kemCompressedULength);
    }

    // v = t^T * y + e2 + Decompress(message)
    final v = KemPolynomial(kemN);
    for (var j = 0; j < kemK; j++) {
      kemMultiplyAndAdd(v, t[j], y[j]);
    }
    kemInverseNtt(v);
    kemAdd(v, _sampleNoise(randomness, 2 * kemK));
    final mu = kemByteDecode(message, 0, 1);
    kemDecompress(mu, 1);
    kemAdd(v, mu);
    kemCompress(v, kemDv);
    kemByteEncode(v, kemDv, ciphertext, kemK * kemCompressedULength);

    return ciphertext;
  }

  /// Decrypts [ciphertext] with [decryptionKey] and returns the 32-byte
  /// message (FIPS 203, algorithm 15).
  static Uint8List decrypt(Uint8List decryptionKey, Uint8List ciphertext) {
    // w = v - s^T * u
    final product = KemPolynomial(kemN);
    for (var i = 0; i < kemK; i++) {
      final u = kemByteDecode(ciphertext, i * kemCompressedULength, kemDu);
      kemDecompress(u, kemDu);
      kemNtt(u);
      final s = _decodeReduced(decryptionKey, i * kemPolynomialLength);
      kemMultiplyAndAdd(product, s, u);
    }
    kemInverseNtt(product);

    final w = kemByteDecode(ciphertext, kemK * kemCompressedULength, kemDv);
    kemDecompress(w, kemDv);
    kemSubtract(w, product);
    kemCompress(w, 1);

    final message = Uint8List(kemSymmetricLength);
    kemByteEncode(w, 1, message, 0);
    return message;
  }

  /// Expands the seed [rho] into the public matrix, already in the NTT domain.
  ///
  /// The entry in row `i` and column `j` is stored at index `i * k + j`.
  static List<KemPolynomial> _sampleMatrix(Uint8List rho) => [
    for (var i = 0; i < kemK; i++)
      for (var j = 0; j < kemK; j++) _sampleUniform(rho, j, i),
  ];

  /// Samples a uniformly random polynomial in the NTT domain by rejection
  /// sampling from SHAKE128 (FIPS 203, algorithm 7).
  static KemPolynomial _sampleUniform(Uint8List rho, int j, int i) {
    final xof = KeccakSponge.shake128()
      ..absorb(rho)
      ..absorb([j, i]);
    final f = KemPolynomial(kemN);
    var count = 0;
    while (count < kemN) {
      // One SHAKE128 block holds 56 candidate triples.
      final block = xof.squeeze(168);
      for (var offset = 0; offset < 168 && count < kemN; offset += 3) {
        final d1 = block[offset] | ((block[offset + 1] & 0x0f) << 8);
        final d2 = (block[offset + 1] >> 4) | (block[offset + 2] << 4);
        if (d1 < kemQ) f[count++] = d1;
        if (d2 < kemQ && count < kemN) f[count++] = d2;
      }
    }
    return f;
  }

  /// Samples a polynomial with small coefficients from the centered binomial
  /// distribution, using `PRF(seed, nonce)` as the source of randomness
  /// (FIPS 203, algorithm 8, with eta = 2).
  static KemPolynomial _sampleNoise(Uint8List seed, int nonce) {
    final bytes = shake256([
      seed,
      [nonce],
    ], 64 * kemEta);
    final f = KemPolynomial(kemN);
    for (var i = 0; i < bytes.length; i++) {
      final byte = bytes[i];
      // Each coefficient is (b0 + b1) - (b2 + b3) for four consecutive bits.
      final low =
          (byte & 1) +
          ((byte >> 1) & 1) -
          ((byte >> 2) & 1) -
          ((byte >> 3) & 1);
      final high =
          ((byte >> 4) & 1) +
          ((byte >> 5) & 1) -
          ((byte >> 6) & 1) -
          (byte >> 7);
      f[2 * i] = kemNormalize(low + kemQ);
      f[2 * i + 1] = kemNormalize(high + kemQ);
    }
    return f;
  }

  /// Applies the forward NTT to [f] in place and returns it.
  static KemPolynomial _toNtt(KemPolynomial f) {
    kemNtt(f);
    return f;
  }

  /// Decodes a polynomial stored with 12 bits per coefficient and reduces
  /// every coefficient modulo q, as FIPS 203 specifies for `ByteDecode_12`.
  static KemPolynomial _decodeReduced(Uint8List input, int offset) {
    final f = kemByteDecode(input, offset, 12);
    for (var i = 0; i < kemN; i++) {
      f[i] = kemNormalize(f[i]);
    }
    return f;
  }
}
