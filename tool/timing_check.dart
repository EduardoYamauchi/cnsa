// A statistical timing check in the style of dudect (Reparaz, Balasch and
// Verbauwhede, "Dude, is my code constant time?", 2016).
//
// Each case times one operation on two classes of input that differ only in
// secret data. The classes are interleaved at random, the slowest five
// percent of all measurements are dropped to remove interruptions, and
// Welch's t-test compares the two means. A large |t| says the running time
// depends on the class.
//
// Passing does not prove that the code is constant-time. It says that this
// machine, with this compiler and this number of samples, could not tell the
// classes apart. The control case uses a comparison that stops at the first
// difference, to show that the method detects a real leak.
//
// Some operations cannot be constant-time as a whole. Expanding the public
// matrix and sampling the secret vectors of ML-DSA are rejection loops in
// the standards, and whether a comparison accepts is visible to the caller
// anyway. Those cases are measured and printed for information, and they
// do not affect the exit code. Around them, the cases that count hold the
// public input fixed and vary only the secret.
//
// Compile it ahead of time for stable numbers:
//
//   dart compile exe tool/timing_check.dart -o timing_check
//   ./timing_check
//
// The exit code is 1 if a case is flagged or the control is not.
//
//   ./timing_check --diagnose-pem
//
// runs the cases of risk R-15 in doc/SECURITY_REVIEW.md instead. For
// decoding: PEM decoding of a private key, a null case, the armor check and
// line break removal alone, Base64 decoding of the package and the Base64
// decoder the package had up to version 1.0.0,
// which is expected to be flagged on some x64 processors. For encoding:
// PEM encoding of a private key, a null case, Base64 encoding of the
// package and the Base64 encoder of version 1.1.1, which selected with masks
// and is expected to be flagged on some AMD processors. The two copies of
// earlier code are printed for information. The exit code is 1 if a case of
// the package or a null case is flagged.
//
//   ./timing_check --diagnose-ghash
//
// runs the cases of risk R-17: GHASH multiplication of the package on an
// all-zero block, a null case and a fixed case, next to a copy of the code
// of 1.1.3, which used integer multiplications and was flagged on AMD EPYC
// processors, a copy of the code of 1.2.0, built from shifts and masks, and
// an unreleased version whose masks came from the block, flagged on an AMD
// EPYC 9V74. The copies are printed for information. The exit code is 1 if a case of
// the package is flagged.
//
// When the environment variable GITHUB_STEP_SUMMARY names a file, as it does
// in GitHub Actions, every mode also appends a table of their results and the
// processor model to it, so a flagged case shows on the page of the run.

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:cnsa/src/internal/aes256.dart';
import 'package:cnsa/src/internal/base64.dart';
import 'package:cnsa/src/internal/bytes.dart';
import 'package:cnsa/src/internal/ghash.dart';
import 'package:cnsa/src/internal/keccak.dart';
import 'package:cnsa/src/internal/pem.dart';
import 'package:cnsa/src/mldsa/codec.dart';
import 'package:cnsa/src/mldsa/field.dart';
import 'package:cnsa/src/mldsa/ml_dsa_internal.dart';
import 'package:cnsa/src/mldsa/ntt.dart';
import 'package:cnsa/src/mldsa/params.dart';
import 'package:cnsa/src/mldsa/rounding.dart';
import 'package:cnsa/src/mldsa/sampling.dart';
import 'package:cnsa/src/mlkem/field.dart';
import 'package:cnsa/src/mlkem/k_pke.dart';
import 'package:cnsa/src/mlkem/ntt.dart';
import 'package:cnsa/src/mlkem/params.dart';

/// |t| at or above this value flags a case, the threshold dudect uses.
const double threshold = 4.5;

/// Keeps results alive so the compiler cannot drop the timed work.
int sink = 0;

final Random random = Random(20261203);

Uint8List randomBytes(int length) =>
    Uint8List.fromList(List<int>.generate(length, (_) => random.nextInt(256)));

/// One timing experiment.
final class TimingCase {
  TimingCase(
    this.name, {
    required this.classA,
    required this.classB,
    required this.samples,
    required this.prepare,
    required this.run,
    this.isControl = false,
    this.information,
  });

  final String name;
  final String classA;
  final String classB;
  final int samples;

  /// Loads the input for one measurement of class 0 or 1. Not timed. Both
  /// classes do the same work here and end up in the same buffers, so the
  /// state of the processor caches is the same when the timing starts.
  final void Function(int inputClass) prepare;

  /// The timed operation.
  final void Function() run;

  /// A control is expected to be flagged.
  final bool isControl;

  /// Set for a case that is expected to vary for a reason that is not a
  /// leak of this implementation, and says the reason in a few words: the
  /// classes differ in public data, the standard specifies a loop whose
  /// length depends on the input, or the case times a copy of earlier code
  /// for comparison. The result is printed for information and does not
  /// affect the exit code.
  final String? information;
}

final class TimingResult {
  TimingResult(this.meanA, this.meanB, this.t);

  final double meanA;
  final double meanB;
  final double t;
}

TimingResult measure(TimingCase timingCase) {
  final clock = Stopwatch()..start();
  final ticks = <List<int>>[<int>[], <int>[]];

  // Warm up both classes before measuring.
  for (var i = 0; i < timingCase.samples ~/ 10; i++) {
    timingCase.prepare(i & 1);
    timingCase.run();
  }
  for (var i = 0; i < timingCase.samples; i++) {
    final inputClass = random.nextInt(2);
    timingCase.prepare(inputClass);
    final start = clock.elapsedTicks;
    timingCase.run();
    ticks[inputClass].add(clock.elapsedTicks - start);
  }

  final pooled = [...ticks[0], ...ticks[1]]..sort();
  final cutoff = pooled[(pooled.length * 0.95).floor()];
  final a = ticks[0].where((value) => value <= cutoff).toList();
  final b = ticks[1].where((value) => value <= cutoff).toList();

  final meanA = _mean(a);
  final meanB = _mean(b);
  final standardError = sqrt(
    _variance(a, meanA) / a.length + _variance(b, meanB) / b.length,
  );
  final t = standardError == 0 ? 0.0 : (meanA - meanB) / standardError;
  return TimingResult(meanA, meanB, t);
}

double _mean(List<int> values) =>
    values.fold<int>(0, (sum, value) => sum + value) / values.length;

double _variance(List<int> values, double mean) =>
    values.fold<double>(
      0,
      (sum, value) => sum + (value - mean) * (value - mean),
    ) /
    (values.length - 1);

/// A comparison that returns at the first difference. This is the leak the
/// method must be able to see.
bool leakyEquals(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// The commitment hash that the first attempt of the signing loop computes
/// for [key], [mu] and [randomizer] (FIPS 204, algorithm 7, lines 7 to 15
/// with the counter at zero).
Uint8List firstAttemptCommitment(
  DsaPrivateKey key,
  Uint8List mu,
  Uint8List randomizer,
) {
  final matrix = dsaExpandMatrix(key.rho);
  final maskSeed = shake256([key.signingSeed, randomizer, mu], 64);
  final yHat = [for (final y in dsaExpandMask(maskSeed, 0)) dsaNtt(y)];
  final w1 = <DsaPolynomial>[];
  for (var i = 0; i < dsaK; i++) {
    final w = DsaPolynomial(dsaN);
    for (var j = 0; j < dsaL; j++) {
      dsaMultiplyAndAdd(w, matrix[i * dsaL + j], yHat[j]);
    }
    dsaInverseNtt(w);
    for (var j = 0; j < dsaN; j++) {
      w[j] = dsaHighBits(w[j]);
    }
    w1.add(w);
  }
  return shake256([mu, dsaEncodeW1(w1)], dsaCommitmentHashLength);
}

/// Returns a randomizer for which signing [mu] with [key] succeeds at the
/// first attempt of the rejection loop.
///
/// A signature starts with its commitment hash, so the first attempt was
/// the accepted one exactly when the signature starts with the hash that
/// attempt computes.
Uint8List firstAttemptRandomizer(DsaPrivateKey key, Uint8List mu) {
  while (true) {
    final randomizer = randomBytes(dsaSeedLength);
    final signature = MlDsaInternal.sign(key, mu, randomizer);
    final commitment = firstAttemptCommitment(key, mu, randomizer);
    if (leakyEquals(
      Uint8List.sublistView(signature, 0, dsaCommitmentHashLength),
      commitment,
    )) {
      return randomizer;
    }
  }
}

List<TimingCase> buildCases() {
  final cases = <TimingCase>[];

  // ML-KEM-1024 decapsulation: a valid ciphertext against a tampered one,
  // which takes the implicit rejection path.
  {
    final keys = MlKem1024.generateKeyPair();
    final valid = [
      for (var i = 0; i < 32; i++)
        MlKem1024.encapsulate(keys.encapsulationKey).ciphertext,
    ];
    final tampered = [
      for (final ciphertext in valid)
        Uint8List.fromList(ciphertext)
          ..[random.nextInt(ciphertext.length)] ^= 1 << random.nextInt(8),
    ];
    final ciphertext = Uint8List(MlKem1024.ciphertextLength);
    cases.add(
      TimingCase(
        'ML-KEM-1024 decapsulate',
        classA: 'valid ciphertext',
        classB: 'tampered ciphertext',
        samples: 6000,
        prepare: (inputClass) => ciphertext.setAll(
          0,
          (inputClass == 0 ? valid : tampered)[random.nextInt(32)],
        ),
        run: () {
          sink ^= MlKem1024.decapsulate(keys.decapsulationKey, ciphertext)[0];
        },
      ),
    );
  }

  // The part of decapsulation that uses the secret key: K-PKE decryption of
  // one ciphertext under one fixed key against many random keys.
  {
    final pairs = [for (var i = 0; i < 33; i++) MlKem1024.generateKeyPair()];
    final ciphertext = MlKem1024.encapsulate(
      pairs[0].encapsulationKey,
    ).ciphertext;
    final key = Uint8List(kemPkeDecryptionKeyLength);
    cases.add(
      TimingCase(
        'ML-KEM-1024 decryption with the secret key',
        classA: 'one fixed key',
        classB: 'random keys',
        samples: 20000,
        prepare: (inputClass) {
          final index = 1 + random.nextInt(32);
          key.setRange(
            0,
            key.length,
            pairs[inputClass == 0 ? 0 : index].decapsulationKey,
          );
        },
        run: () {
          sink ^= KPke.decrypt(key, ciphertext)[0];
        },
      ),
    );

    // Encapsulation expands the public matrix by rejection sampling, so its
    // time depends on the public key. FIPS 203 specifies it that way.
    final publicKey = Uint8List(MlKem1024.encapsulationKeyLength);
    cases.add(
      TimingCase(
        'ML-KEM-1024 encapsulate (public data only)',
        classA: 'one fixed public key',
        classB: 'random public keys',
        samples: 6000,
        information: 'public data',
        prepare: (inputClass) {
          final index = 1 + random.nextInt(32);
          publicKey.setAll(
            0,
            pairs[inputClass == 0 ? 0 : index].encapsulationKey,
          );
        },
        run: () {
          sink ^= MlKem1024.encapsulate(publicKey).ciphertext[0];
        },
      ),
    );
  }

  // K-PKE encryption under one public key. The classes differ in the two
  // secret inputs of encapsulation: the seed the noise is sampled from, and
  // the message. Key generation samples its secret and its noise with the
  // same code.
  {
    final keys = MlKem1024.generateKeyPair();
    final fixedSeed = randomBytes(32);
    final fixedMessage = randomBytes(32);
    final seed = Uint8List(32);
    final message = Uint8List(32);
    cases
      ..add(
        TimingCase(
          'ML-KEM-1024 encryption with a secret noise seed',
          classA: 'one fixed seed',
          classB: 'random seeds',
          samples: 6000,
          prepare: (inputClass) {
            message.setAll(0, fixedMessage);
            for (var i = 0; i < 32; i++) {
              final byte = random.nextInt(256);
              seed[i] = inputClass == 0 ? fixedSeed[i] : byte;
            }
          },
          run: () {
            sink ^= KPke.encrypt(keys.encapsulationKey, message, seed)[0];
          },
        ),
      )
      ..add(
        TimingCase(
          'ML-KEM-1024 encryption of a secret message',
          classA: 'all-zero message',
          classB: 'random messages',
          samples: 6000,
          prepare: (inputClass) {
            seed.setAll(0, fixedSeed);
            for (var i = 0; i < 32; i++) {
              final byte = random.nextInt(256);
              message[i] = inputClass == 0 ? 0 : byte;
            }
          },
          run: () {
            sink ^= KPke.encrypt(keys.encapsulationKey, message, seed)[0];
          },
        ),
      );

    // Key generation as a whole expands the public matrix by rejection
    // sampling from a value derived from the seed, so its time depends on
    // the seed. FIPS 203 specifies it that way.
    final fixedKeySeed = randomBytes(64);
    final keySeed = Uint8List(64);
    cases.add(
      TimingCase(
        'ML-KEM-1024 key generation (public matrix)',
        classA: 'one fixed seed',
        classB: 'random seeds',
        samples: 6000,
        information: 'rejection sampling of the public matrix',
        prepare: (inputClass) {
          for (var i = 0; i < 64; i++) {
            final byte = random.nextInt(256);
            keySeed[i] = inputClass == 0 ? fixedKeySeed[i] : byte;
          }
        },
        run: () {
          sink ^= MlKem1024.keyPairFromSeed(keySeed).encapsulationKey[0];
        },
      ),
    );
  }

  // ML-KEM arithmetic: reduction and the forward transform.
  {
    final values = Int32List(4096);
    cases.add(
      TimingCase(
        'ML-KEM reduction modulo q',
        classA: 'all zero',
        classB: 'random',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < values.length; i++) {
            final value = random.nextInt(1 << 25);
            values[i] = inputClass == 0 ? 0 : value;
          }
        },
        run: () {
          var sum = 0;
          for (var round = 0; round < 8; round++) {
            for (var i = 0; i < values.length; i++) {
              sum += kemReduce(values[i]);
            }
          }
          sink ^= sum;
        },
      ),
    );

    final source = KemPolynomial(kemN);
    final work = KemPolynomial(kemN);
    cases.add(
      TimingCase(
        'ML-KEM forward NTT',
        classA: 'small coefficients',
        classB: 'uniform coefficients',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < kemN; i++) {
            final small = kemNormalize(random.nextInt(5) - 2 + kemQ);
            final uniform = random.nextInt(kemQ);
            source[i] = inputClass == 0 ? small : uniform;
          }
        },
        run: () {
          for (var round = 0; round < 16; round++) {
            work.setAll(0, source);
            kemNtt(work);
          }
          sink ^= work[0];
        },
      ),
    );
  }

  // ML-DSA arithmetic: reduction, rounding and the forward transform.
  {
    final values = Int64List(4096);
    cases.add(
      TimingCase(
        'ML-DSA reduction modulo q',
        classA: 'all zero',
        classB: 'random products',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < values.length; i++) {
            final product = random.nextInt(dsaQ) * random.nextInt(dsaQ);
            values[i] = inputClass == 0 ? 0 : product;
          }
        },
        run: () {
          var sum = 0;
          for (var round = 0; round < 8; round++) {
            for (var i = 0; i < values.length; i++) {
              sum += dsaReduce(values[i]);
            }
          }
          sink ^= sum;
        },
      ),
    );

    final residues = Int32List(4096);
    cases.add(
      TimingCase(
        'ML-DSA high and low bits',
        classA: 'all zero',
        classB: 'random residues',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < residues.length; i++) {
            final residue = random.nextInt(dsaQ);
            residues[i] = inputClass == 0 ? 0 : residue;
          }
        },
        run: () {
          var sum = 0;
          for (var round = 0; round < 8; round++) {
            for (var i = 0; i < residues.length; i++) {
              sum += dsaHighBits(residues[i]) + dsaLowBits(residues[i]);
              sum += dsaMagnitude(residues[i]);
            }
          }
          sink ^= sum;
        },
      ),
    );

    final source = DsaPolynomial(dsaN);
    final work = DsaPolynomial(dsaN);
    cases.add(
      TimingCase(
        'ML-DSA forward NTT',
        classA: 'small coefficients',
        classB: 'uniform coefficients',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < dsaN; i++) {
            final small = dsaFromSigned(random.nextInt(5) - 2);
            final uniform = random.nextInt(dsaQ);
            source[i] = inputClass == 0 ? small : uniform;
          }
        },
        run: () {
          for (var round = 0; round < 8; round++) {
            work.setAll(0, source);
            dsaNtt(work);
          }
          sink ^= work[0];
        },
      ),
    );
  }

  // ML-DSA-87 with the public matrix fixed. Every private key below has the
  // same matrix seed, so the rejection sampling of the matrix costs the
  // same in both classes and only the secret parts differ. The keys are
  // real ones with that seed overwritten. They no longer match their public
  // keys, which the code under test does not depend on.
  {
    final matrixSeed = randomBytes(dsaSeedLength);
    final privateKeys = [
      for (var i = 0; i < 33; i++)
        Uint8List.fromList(MlDsa87.generateKeyPair().privateKey)
          ..setAll(0, matrixSeed),
    ];
    final privateKey = Uint8List(dsaPrivateKeyLength);
    cases.add(
      TimingCase(
        'ML-DSA-87 public key from the secret vectors',
        classA: 'one fixed key',
        classB: 'random keys',
        samples: 4000,
        prepare: (inputClass) {
          final index = 1 + random.nextInt(32);
          privateKey.setAll(0, privateKeys[inputClass == 0 ? 0 : index]);
        },
        run: () {
          final key = DsaPrivateKey.tryDecode(privateKey)!;
          sink ^= MlDsaInternal.publicKeyOf(key) == null ? 1 : 2;
        },
      ),
    );

    // One attempt of the signing loop. Each key comes with a randomizer for
    // which the first attempt is accepted, so every timed call runs the
    // loop exactly once, from the mask to the encoded signature.
    final mu = randomBytes(dsaDigestLength);
    final keyRandomizers = [
      for (final key in privateKeys)
        firstAttemptRandomizer(DsaPrivateKey.tryDecode(key)!, mu),
    ];
    final randomizer = Uint8List(dsaSeedLength);
    final representative = Uint8List(dsaDigestLength);
    cases.add(
      TimingCase(
        'ML-DSA-87 signing attempt, secret key',
        classA: 'one fixed key',
        classB: 'random keys',
        samples: 6000,
        prepare: (inputClass) {
          final index = 1 + random.nextInt(32);
          final chosen = inputClass == 0 ? 0 : index;
          privateKey.setAll(0, privateKeys[chosen]);
          randomizer.setAll(0, keyRandomizers[chosen]);
          representative.setAll(0, mu);
        },
        run: () {
          final key = DsaPrivateKey.tryDecode(privateKey)!;
          sink ^= MlDsaInternal.sign(key, representative, randomizer)[0];
        },
      ),
    );

    // The same attempt under one key. The classes differ in the message
    // and the randomizer, and through them in the secret mask.
    final fixedKey = DsaPrivateKey.tryDecode(privateKeys[0])!;
    final messages = [
      for (var i = 0; i < 33; i++) randomBytes(dsaDigestLength),
    ];
    final messageRandomizers = [
      for (final message in messages) firstAttemptRandomizer(fixedKey, message),
    ];
    cases.add(
      TimingCase(
        'ML-DSA-87 signing attempt, secret mask',
        classA: 'one fixed message and randomizer',
        classB: 'random messages and randomizers',
        samples: 6000,
        prepare: (inputClass) {
          final index = 1 + random.nextInt(32);
          final chosen = inputClass == 0 ? 0 : index;
          representative.setAll(0, messages[chosen]);
          randomizer.setAll(0, messageRandomizers[chosen]);
        },
        run: () {
          sink ^= MlDsaInternal.sign(fixedKey, representative, randomizer)[0];
        },
      ),
    );

    // Key generation as a whole samples the public matrix and the secret
    // vectors by rejection, so its time depends on the seed. FIPS 204
    // specifies both loops (algorithms 30 and 31).
    final fixedKeySeed = randomBytes(dsaSeedLength);
    final keySeed = Uint8List(dsaSeedLength);
    void prepareSeed(int inputClass) {
      for (var i = 0; i < dsaSeedLength; i++) {
        final byte = random.nextInt(256);
        keySeed[i] = inputClass == 0 ? fixedKeySeed[i] : byte;
      }
    }

    cases
      ..add(
        TimingCase(
          'ML-DSA-87 sampling of the secret vectors (rejection loop)',
          classA: 'one fixed seed',
          classB: 'random seeds',
          samples: 20000,
          information: 'rejection sampling specified by FIPS 204',
          prepare: prepareSeed,
          run: () {
            final (s1, _) = dsaExpandSecrets(keySeed);
            sink ^= s1[0][0];
          },
        ),
      )
      ..add(
        TimingCase(
          'ML-DSA-87 key generation (rejection loops)',
          classA: 'one fixed seed',
          classB: 'random seeds',
          samples: 3000,
          information: 'rejection sampling specified by FIPS 204',
          prepare: prepareSeed,
          run: () {
            sink ^= MlDsa87.keyPairFromSeed(keySeed).publicKey[0];
          },
        ),
      );
  }

  // Hashing of secret data: seeds, keys and messages all pass through these
  // functions.
  {
    final data = Uint8List(1024);
    void prepareData(int inputClass) {
      for (var i = 0; i < data.length; i++) {
        final byte = random.nextInt(256);
        data[i] = inputClass == 0 ? 0 : byte;
      }
    }

    cases
      ..add(
        TimingCase(
          'SHA-512 hashing',
          classA: 'all-zero data',
          classB: 'random data',
          samples: 20000,
          prepare: prepareData,
          run: () {
            for (var round = 0; round < 4; round++) {
              sink ^= Sha512.hash(data)[0];
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'SHAKE256 hashing',
          classA: 'all-zero data',
          classB: 'random data',
          samples: 20000,
          prepare: prepareData,
          run: () {
            for (var round = 0; round < 4; round++) {
              sink ^= shake256([data], 64)[0];
            }
          },
        ),
      );
  }

  // PEM text of a private key. The text is rebuilt before every measurement
  // so that both classes read a string that was just allocated. Each class
  // has 32 source texts of its own, so both rebuild from memory that is laid
  // out the same way and only the content differs. Shared Linux x64 runners
  // flagged this case with the Base64 decoder of version 1.0.0, which
  // multiplied by 0 or 1. See R-15 in doc/SECURITY_REVIEW.md.
  {
    const label = 'PRIVATE KEY';
    final zeroTexts = [
      for (var i = 0; i < 32; i++)
        pemEncode(label, Uint8List(dsaPrivateKeyLength)).codeUnits,
    ];
    final randomTexts = [
      for (var i = 0; i < 32; i++)
        pemEncode(label, randomBytes(dsaPrivateKeyLength)).codeUnits,
    ];
    var text = '';
    final key = Uint8List(dsaPrivateKeyLength);
    cases
      ..add(
        TimingCase(
          'PEM decoding of a private key',
          classA: 'all-zero key',
          classB: 'random keys',
          samples: 20000,
          prepare: (inputClass) {
            final index = random.nextInt(32);
            text = String.fromCharCodes(
              inputClass == 0 ? zeroTexts[index] : randomTexts[index],
            );
          },
          run: () {
            for (var round = 0; round < 4; round++) {
              sink ^= pemDecode(label, text)[1];
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'PEM encoding of a private key',
          classA: 'all-zero key',
          classB: 'random keys',
          samples: 20000,
          prepare: (inputClass) {
            for (var i = 0; i < key.length; i++) {
              final byte = random.nextInt(256);
              key[i] = inputClass == 0 ? 0 : byte;
            }
          },
          run: () {
            for (var round = 0; round < 4; round++) {
              sink ^= pemEncode(label, key).codeUnitAt(40);
            }
          },
        ),
      );
  }

  // AES-256: data and key.
  {
    final cipher = Aes256(randomBytes(32));
    final blocks = Uint8List(32);
    final output = Uint8List(32);
    cases.add(
      TimingCase(
        'AES-256 encryption',
        classA: 'all-zero blocks',
        classB: 'random blocks',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < 32; i++) {
            final byte = random.nextInt(256);
            blocks[i] = inputClass == 0 ? 0 : byte;
          }
        },
        run: () {
          for (var round = 0; round < 64; round++) {
            cipher.encryptTwoBlocks(blocks, output);
          }
          sink ^= output[0];
        },
      ),
    );

    final key = Uint8List(32);
    cases.add(
      TimingCase(
        'AES-256 key expansion',
        classA: 'all-zero key',
        classB: 'random keys',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < 32; i++) {
            final byte = random.nextInt(256);
            key[i] = inputClass == 0 ? 0 : byte;
          }
        },
        run: () {
          for (var round = 0; round < 8; round++) {
            Aes256(key).encryptBlock(output, output);
          }
          sink ^= output[0];
        },
      ),
    );
  }

  // GHASH multiplication by the hash subkey.
  {
    final hashKey = GhashKey(randomBytes(16));
    final input = Uint8List(16);
    final block = Uint8List(16);
    cases.add(
      TimingCase(
        'GHASH multiplication',
        classA: 'all-zero block',
        classB: 'random blocks',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < 16; i++) {
            final byte = random.nextInt(256);
            input[i] = inputClass == 0 ? 0 : byte;
          }
        },
        run: () {
          for (var round = 0; round < 128; round++) {
            block.setAll(0, input);
            hashKey.multiply(block);
          }
          sink ^= block[0];
        },
      ),
    );
  }

  // HMAC and HKDF with a secret key. SHA-384 has no table lookup and no
  // branch on its input, so the time should not depend on the key.
  {
    final key = Uint8List(HmacSha384.length);
    final message = randomBytes(64);
    cases.add(
      TimingCase(
        'HMAC-SHA-384 with the secret key',
        classA: 'all-zero key',
        classB: 'random keys',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < key.length; i++) {
            final byte = random.nextInt(256);
            key[i] = inputClass == 0 ? 0 : byte;
          }
        },
        run: () {
          for (var round = 0; round < 8; round++) {
            sink ^= HmacSha384.mac(key, message)[0];
          }
        },
      ),
    );

    final secret = Uint8List(32);
    final info = randomBytes(16);
    cases.add(
      TimingCase(
        'HKDF-SHA-384 with the shared secret',
        classA: 'all-zero secret',
        classB: 'random secrets',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < secret.length; i++) {
            final byte = random.nextInt(256);
            secret[i] = inputClass == 0 ? 0 : byte;
          }
        },
        run: () {
          for (var round = 0; round < 4; round++) {
            sink ^= HkdfSha384.derive(secret, 32, info: info)[0];
          }
        },
      ),
    );
  }

  // Tag comparison. An attacker who forges a tag byte by byte needs the
  // running time to depend on where the first wrong byte is, so the classes
  // are two rejected candidates that differ in that position. The control
  // must be flagged on the same classes.
  {
    final reference = randomBytes(64);
    final candidate = Uint8List(64);
    void prepareRejected(int inputClass) {
      candidate.setAll(0, reference);
      candidate[inputClass == 0 ? 0 : 63] ^= 1;
    }

    // The outcome of a comparison is public: the caller sees an exception or
    // a result. This case reports whether accepting and rejecting take the
    // same time, for information.
    void prepareOutcome(int inputClass) {
      candidate.setAll(0, reference);
      candidate[0] ^= inputClass;
    }

    void compare() {
      var equal = 0;
      for (var round = 0; round < 1024; round++) {
        if (constantTimeEquals(reference, candidate)) equal++;
      }
      sink ^= equal;
    }

    cases
      ..add(
        TimingCase(
          'Constant-time comparison',
          classA: 'first byte differs',
          classB: 'last byte differs',
          samples: 20000,
          prepare: prepareRejected,
          run: compare,
        ),
      )
      ..add(
        TimingCase(
          'Constant-time comparison, outcome (public data only)',
          classA: 'equal',
          classB: 'first byte differs',
          samples: 20000,
          prepare: prepareOutcome,
          information: 'public data',
          run: compare,
        ),
      )
      ..add(
        TimingCase(
          'Control: comparison with early exit',
          classA: 'first byte differs',
          classB: 'last byte differs',
          samples: 20000,
          prepare: prepareRejected,
          isControl: true,
          run: () {
            var equal = 0;
            for (var round = 0; round < 1024; round++) {
              if (leakyEquals(reference, candidate)) equal++;
            }
            sink ^= equal;
          },
        ),
      );
  }

  return cases;
}

/// The part of `pemDecode` that comes before Base64: it checks the armor
/// and removes the line breaks. A copy, so that it can be timed alone.
String pemBody(String label, String text) {
  final begin = '-----BEGIN $label-----';
  final end = '-----END $label-----';
  final trimmed = text.trim();
  if (!trimmed.startsWith(begin) || !trimmed.endsWith(end)) {
    throw FormatException('Expected one PEM block with the label "$label"');
  }
  final body = trimmed.substring(begin.length, trimmed.length - end.length);
  final compact = StringBuffer();
  for (var i = 0; i < body.length; i++) {
    final unit = body.codeUnitAt(i);
    final isWhitespace =
        unit == 0x20 || unit == 0x09 || unit == 0x0a || unit == 0x0d;
    if (!isWhitespace) compact.writeCharCode(unit);
  }
  return compact.toString();
}

/// Cases that take PEM decoding and PEM encoding of a private key apart.
///
/// Every case draws each class from 32 texts or keys of its own. The null
/// cases give both classes the same kind of content: if one is flagged, the
/// method sees something other than the content of the key. The decoding
/// cases end with the decoder the package had up to version 1.0.0, which is
/// the one risk R-15 was found in. The encoding cases end with the encoder
/// of version 1.1.1, which selected with masks where the package multiplies
/// by 0 or 1. One run compares each pair on the same processor.
List<TimingCase> buildPemDiagnosis() {
  const label = 'PRIVATE KEY';
  const poolSize = 32;

  List<List<int>> pemTexts(Uint8List Function() key) => [
    for (var i = 0; i < poolSize; i++) pemEncode(label, key()).codeUnits,
  ];
  List<List<int>> bodiesOf(List<List<int>> texts) => [
    for (final text in texts)
      pemBody(label, String.fromCharCodes(text)).codeUnits,
  ];

  Uint8List zeroKey() => Uint8List(dsaPrivateKeyLength);
  Uint8List randomKey() => randomBytes(dsaPrivateKeyLength);

  final zeroA = pemTexts(zeroKey);
  final randomA = pemTexts(randomKey);
  final randomB = pemTexts(randomKey);

  var text = '';

  /// A case that rebuilds its text from [poolA] or [poolB] before every
  /// measurement and runs [operation] on it four times.
  TimingCase rebuilt(
    String name,
    String classA,
    String classB,
    List<List<int>> poolA,
    List<List<int>> poolB,
    int Function(String) operation, {
    String? information,
  }) => TimingCase(
    name,
    classA: classA,
    classB: classB,
    samples: 20000,
    information: information,
    prepare: (inputClass) {
      final index = random.nextInt(poolSize);
      text = String.fromCharCodes(
        inputClass == 0 ? poolA[index] : poolB[index],
      );
    },
    run: () {
      for (var round = 0; round < 4; round++) {
        sink ^= operation(text);
      }
    },
  );

  int decode(String pem) => pemDecode(label, pem)[1];

  final zeroKeys = [for (var i = 0; i < poolSize; i++) zeroKey()];
  final randomKeysA = [for (var i = 0; i < poolSize; i++) randomKey()];
  final randomKeysB = [for (var i = 0; i < poolSize; i++) randomKey()];
  var key = zeroKeys.first;

  /// A case that picks a key from [poolA] or [poolB] before every
  /// measurement and runs [operation] on it four times.
  TimingCase encoded(
    String name,
    String classA,
    String classB,
    List<Uint8List> poolA,
    List<Uint8List> poolB,
    int Function(Uint8List) operation, {
    String? information,
  }) => TimingCase(
    name,
    classA: classA,
    classB: classB,
    samples: 20000,
    information: information,
    prepare: (inputClass) {
      final index = random.nextInt(poolSize);
      key = inputClass == 0 ? poolA[index] : poolB[index];
    },
    run: () {
      for (var round = 0; round < 4; round++) {
        sink ^= operation(key);
      }
    },
  );

  int encodePem(Uint8List key) => pemEncode(label, key).codeUnitAt(40);

  // The older encoder must give the same text, or the comparison is void.
  for (final key in [...zeroKeys, ...randomKeysA, ...randomKeysB]) {
    if (base64EncodeMasked(key) != base64Encode(key)) {
      throw StateError('The encoder of 1.1.1 gives another text');
    }
  }
  final zeroBodies = bodiesOf(zeroA);
  final randomBodies = bodiesOf(randomA);

  TimingCase onBody(
    String name,
    int Function(String) operation, {
    String? information,
  }) => rebuilt(
    name,
    'all-zero key',
    'random keys',
    zeroBodies,
    randomBodies,
    operation,
    information: information,
  );

  const earlierCode = 'earlier code, kept to compare';

  return [
    rebuilt(
      'PEM decoding',
      'all-zero key',
      'random keys',
      zeroA,
      randomA,
      decode,
    ),
    rebuilt(
      'PEM decoding, null case with random keys',
      'random keys',
      'other random keys',
      randomA,
      randomB,
      decode,
    ),
    // The step before Base64 alone: on the Xeon 8370C, PEM decoding was
    // flagged in a run where Base64 decoding alone was not.
    rebuilt(
      'PEM armor and line breaks',
      'all-zero key',
      'random keys',
      zeroA,
      randomA,
      (pem) => pemBody(label, pem).codeUnitAt(10),
    ),
    onBody('Base64 decoding of the package', (body) => base64Decode(body)[1]),
    onBody(
      'Base64 decoding as in version 1.0.0, with multiplications',
      (body) => base64DecodeMultiplied(body)[1],
      information: earlierCode,
    ),
    encoded(
      'PEM encoding',
      'all-zero key',
      'random keys',
      zeroKeys,
      randomKeysA,
      encodePem,
    ),
    encoded(
      'PEM encoding, null case with random keys',
      'random keys',
      'other random keys',
      randomKeysA,
      randomKeysB,
      encodePem,
    ),
    encoded(
      'Base64 encoding of the package',
      'all-zero key',
      'random keys',
      zeroKeys,
      randomKeysA,
      (key) => base64Encode(key).codeUnitAt(40),
    ),
    encoded(
      'Base64 encoding as in version 1.1.1, with masks',
      'all-zero key',
      'random keys',
      zeroKeys,
      randomKeysA,
      (key) => base64EncodeMasked(key).codeUnitAt(40),
      information: earlierCode,
    ),
  ];
}

/// 0xff if [value] is at least [bound], else 0, for values from 0 to 255.
int atLeastMask(int value, int bound) {
  final bit = atLeast(value, bound);
  return (bit << 8) - bit;
}

/// The sextet encoder of version 1.1.1: each boundary selects its offset
/// with a mask of 0xff or 0.
int sextetEncodeMasked(int value) {
  var character = value + 0x41;
  character += atLeastMask(value, 26) & 6;
  character -= atLeastMask(value, 52) & 75;
  character -= atLeastMask(value, 62) & 15;
  character += atLeastMask(value, 63) & 3;
  return character;
}

/// The encoding loop of the package around [sextetEncodeMasked], as it was
/// in version 1.1.1.
String base64EncodeMasked(Uint8List bytes) {
  final output = Uint8List(((bytes.length + 2) ~/ 3) << 2);
  var position = 0;
  for (var i = 0; i < bytes.length; i += 3) {
    final remaining = bytes.length - i;
    final b0 = bytes[i];
    final b1 = remaining > 1 ? bytes[i + 1] : 0;
    final b2 = remaining > 2 ? bytes[i + 2] : 0;
    output[position++] = sextetEncodeMasked(b0 >> 2);
    output[position++] = sextetEncodeMasked(((b0 & 0x03) << 4) | (b1 >> 4));
    output[position++] = remaining > 1
        ? sextetEncodeMasked(((b1 & 0x0f) << 2) | (b2 >> 6))
        : 0x3d;
    output[position++] = remaining > 2 ? sextetEncodeMasked(b2 & 0x3f) : 0x3d;
  }
  return String.fromCharCodes(output);
}

/// 1 if [value] is at least [bound], else 0, for values from 0 to 255.
int atLeast(int value, int bound) => (value + 256 - bound) >> 8;

/// 1 if [low] <= [value] <= [high], else 0, for values from 0 to 255.
int inRange(int value, int low, int high) =>
    atLeast(value, low) & atLeast(high, value);

/// The sextet decoder the package had up to version 1.0.0: each range
/// contributes its value times a 0 or 1.
int sextetMultiplied(int unit) {
  final upper = inRange(unit, 0x41, 0x5a);
  final lower = inRange(unit, 0x61, 0x7a);
  final digit = inRange(unit, 0x30, 0x39);
  final plus = inRange(unit, 0x2b, 0x2b);
  final slash = inRange(unit, 0x2f, 0x2f);
  final value =
      upper * (unit - 0x41) +
      lower * (unit - 0x61 + 26) +
      digit * (unit - 0x30 + 52) +
      plus * 62 +
      slash * 63;
  final valid = upper + lower + digit + plus + slash;
  return value + (1 - valid) * 64;
}

/// The decoding loop of the package around [sextetMultiplied], as it was up
/// to version 1.0.0. The length checks are left out: the diagnosis only
/// passes complete texts.
Uint8List base64DecodeMultiplied(String text) {
  final length = text.length;
  var paddingCount = 0;
  if (text.codeUnitAt(length - 1) == 0x3d) paddingCount++;
  if (text.codeUnitAt(length - 2) == 0x3d) paddingCount++;
  final characterCount = length - paddingCount;

  final output = Uint8List((length >> 2) * 3 - paddingCount);
  var invalid = 0;
  var position = 0;
  for (var i = 0; i < length; i += 4) {
    var group = 0;
    for (var j = 0; j < 4; j++) {
      var sextet = 0;
      if (i + j < characterCount) {
        final unit = text.codeUnitAt(i + j);
        invalid |= unit >> 7;
        final decoded = sextetMultiplied(unit & 0x7f);
        invalid |= decoded >> 6;
        sextet = decoded & 0x3f;
      }
      group = (group << 6) | sextet;
    }
    if (position < output.length) output[position++] = group >> 16;
    if (position < output.length) output[position++] = (group >> 8) & 0xff;
    if (position < output.length) {
      output[position++] = group & 0xff;
    } else {
      invalid |= group & (paddingCount == 2 ? 0xffff : 0xff);
    }
  }
  if (invalid != 0) throw const FormatException('Not valid Base64');
  return output;
}

/// A copy of `GhashKey` as it was up to 1.1.3, when `_multiply32` used
/// integer multiplications on bits spread three positions apart. Kept to
/// compare with the package on the processors where risk R-17 showed.
final class MultipliedGhashKey {
  /// Prepares multiplication by the 16-byte hash subkey [h].
  MultipliedGhashKey(Uint8List h) {
    final view = ByteData.sublistView(h);
    _h0 = view.getUint32(12);
    _h1 = view.getUint32(8);
    _h2 = view.getUint32(4);
    _h3 = view.getUint32(0);
  }

  // The subkey as an integer, least significant word first.
  late final int _h0;
  late final int _h1;
  late final int _h2;
  late final int _h3;

  final Uint32List _low = Uint32List(4);
  final Uint32List _high = Uint32List(4);
  final Uint32List _middle = Uint32List(4);
  final Uint32List _product = Uint32List(8);

  // The result of the last call to [_multiply32].
  int _wordLow = 0;
  int _wordHigh = 0;

  /// Replaces the 16-byte block [y] with `y * H`.
  void multiply(Uint8List y) {
    final view = ByteData.sublistView(y);
    final a0 = view.getUint32(12);
    final a1 = view.getUint32(8);
    final a2 = view.getUint32(4);
    final a3 = view.getUint32(0);

    // Karatsuba: three 64-bit products instead of four.
    final low = _low;
    final high = _high;
    final middle = _middle;
    _multiply64(a0, a1, _h0, _h1, low);
    _multiply64(a2, a3, _h2, _h3, high);
    _multiply64(a0 ^ a2, a1 ^ a3, _h0 ^ _h2, _h1 ^ _h3, middle);
    for (var i = 0; i < 4; i++) {
      middle[i] ^= low[i] ^ high[i];
    }

    // GCM numbers the bits of a block from the most significant end. Read
    // as ordinary integers the operands are therefore bit-reversed, and so
    // is their 255-bit product, which has to move up by one bit to line up
    // with the 256-bit result.
    final z = _product;
    final c0 = low[0];
    final c1 = low[1];
    final c2 = low[2] ^ middle[0];
    final c3 = low[3] ^ middle[1];
    final c4 = high[0] ^ middle[2];
    final c5 = high[1] ^ middle[3];
    final c6 = high[2];
    final c7 = high[3];
    z[0] = c0 << 1;
    z[1] = (c1 << 1) | (c0 >>> 31);
    z[2] = (c2 << 1) | (c1 >>> 31);
    z[3] = (c3 << 1) | (c2 >>> 31);
    z[4] = (c4 << 1) | (c3 >>> 31);
    z[5] = (c5 << 1) | (c4 >>> 31);
    z[6] = (c6 << 1) | (c5 >>> 31);
    z[7] = (c7 << 1) | (c6 >>> 31);

    // Reduce modulo x^128 + x^7 + x^2 + x + 1. The low four words hold the
    // terms x^128 and above. Each folds into the word four places up, and
    // the bits that fall off the end go to the word three places up.
    for (var i = 0; i < 4; i++) {
      final word = z[i];
      z[i + 4] ^= word ^ (word >>> 1) ^ (word >>> 2) ^ (word >>> 7);
      z[i + 3] ^= (word << 31) ^ (word << 30) ^ (word << 25);
    }

    view
      ..setUint32(0, z[7])
      ..setUint32(4, z[6])
      ..setUint32(8, z[5])
      ..setUint32(12, z[4]);
  }

  /// Writes the 128-bit carry-less product of the 64-bit values `a1:a0` and
  /// `b1:b0` to [out], least significant word first.
  void _multiply64(int a0, int a1, int b0, int b1, Uint32List out) {
    _multiply32(a0, b0);
    final lowLow = _wordLow;
    final lowHigh = _wordHigh;
    _multiply32(a1, b1);
    final highLow = _wordLow;
    final highHigh = _wordHigh;
    _multiply32(a0 ^ a1, b0 ^ b1);
    final middleLow = _wordLow ^ lowLow ^ highLow;
    final middleHigh = _wordHigh ^ lowHigh ^ highHigh;
    out[0] = lowLow;
    out[1] = lowHigh ^ middleLow;
    out[2] = highLow ^ middleHigh;
    out[3] = highHigh;
  }

  /// Computes the 64-bit carry-less product of two 32-bit words and leaves
  /// its halves in [_wordLow] and [_wordHigh].
  void _multiply32(int a, int b) {
    final aLow = a & 0xffff;
    final aHigh = a >>> 16;
    final bLow = b & 0xffff;
    final bHigh = b >>> 16;
    final low = _multiply16(aLow, bLow);
    final high = _multiply16(aHigh, bHigh);
    final middle = _multiply16(aLow ^ aHigh, bLow ^ bHigh) ^ low ^ high;
    _wordLow = (low ^ (middle << 16)) & 0xffffffff;
    _wordHigh = high ^ (middle >>> 16);
  }

  /// The 31-bit carry-less product of two 16-bit values.
  ///
  /// Each operand is split into the bits at positions 0, 1 and 2 modulo 3.
  /// In the integer product of two such parts, at most six partial products
  /// land on the same position, so their sum fits in the three bits before
  /// the next position of that group and its lowest bit is the carry-less
  /// result.
  static int _multiply16(int x, int y) {
    final x0 = x & 0x9249;
    final x1 = x & 0x2492;
    final x2 = x & 0x4924;
    final y0 = y & 0x9249;
    final y1 = y & 0x2492;
    final y2 = y & 0x4924;
    final z0 = (x0 * y0) ^ (x1 * y2) ^ (x2 * y1);
    final z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y2);
    final z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0);
    return (z0 & 0x49249249) | (z1 & 0x92492492) | (z2 & 0x24924924);
  }
}

/// A copy of `GhashKey` as it was in 1.2.0, when it built the product
/// from 32-bit word products made of shifts and masks. Kept to compare
/// with the package, for risk R-17.
final class ShiftAndMaskGhashKey {
  /// Prepares multiplication by the 16-byte hash subkey [h].
  ShiftAndMaskGhashKey(Uint8List h) {
    final view = ByteData.sublistView(h);
    _h0 = view.getUint32(12);
    _h1 = view.getUint32(8);
    _h2 = view.getUint32(4);
    _h3 = view.getUint32(0);
  }

  // The subkey as an integer, least significant word first.
  late final int _h0;
  late final int _h1;
  late final int _h2;
  late final int _h3;

  final Uint32List _low = Uint32List(4);
  final Uint32List _high = Uint32List(4);
  final Uint32List _middle = Uint32List(4);
  final Uint32List _product = Uint32List(8);

  // The result of the last call to [_multiply32].
  int _wordLow = 0;
  int _wordHigh = 0;

  /// Replaces the 16-byte block [y] with `y * H`.
  void multiply(Uint8List y) {
    final view = ByteData.sublistView(y);
    final a0 = view.getUint32(12);
    final a1 = view.getUint32(8);
    final a2 = view.getUint32(4);
    final a3 = view.getUint32(0);

    // Karatsuba: three 64-bit products instead of four.
    final low = _low;
    final high = _high;
    final middle = _middle;
    _multiply64(a0, a1, _h0, _h1, low);
    _multiply64(a2, a3, _h2, _h3, high);
    _multiply64(a0 ^ a2, a1 ^ a3, _h0 ^ _h2, _h1 ^ _h3, middle);
    for (var i = 0; i < 4; i++) {
      middle[i] ^= low[i] ^ high[i];
    }

    // GCM numbers the bits of a block from the most significant end. Read
    // as ordinary integers the operands are therefore bit-reversed, and so
    // is their 255-bit product, which has to move up by one bit to line up
    // with the 256-bit result.
    final z = _product;
    final c0 = low[0];
    final c1 = low[1];
    final c2 = low[2] ^ middle[0];
    final c3 = low[3] ^ middle[1];
    final c4 = high[0] ^ middle[2];
    final c5 = high[1] ^ middle[3];
    final c6 = high[2];
    final c7 = high[3];
    z[0] = c0 << 1;
    z[1] = (c1 << 1) | (c0 >>> 31);
    z[2] = (c2 << 1) | (c1 >>> 31);
    z[3] = (c3 << 1) | (c2 >>> 31);
    z[4] = (c4 << 1) | (c3 >>> 31);
    z[5] = (c5 << 1) | (c4 >>> 31);
    z[6] = (c6 << 1) | (c5 >>> 31);
    z[7] = (c7 << 1) | (c6 >>> 31);

    // Reduce modulo x^128 + x^7 + x^2 + x + 1. The low four words hold the
    // terms x^128 and above. Each folds into the word four places up, and
    // the bits that fall off the end go to the word three places up.
    for (var i = 0; i < 4; i++) {
      final word = z[i];
      z[i + 4] ^= word ^ (word >>> 1) ^ (word >>> 2) ^ (word >>> 7);
      z[i + 3] ^= (word << 31) ^ (word << 30) ^ (word << 25);
    }

    view
      ..setUint32(0, z[7])
      ..setUint32(4, z[6])
      ..setUint32(8, z[5])
      ..setUint32(12, z[4]);
  }

  /// Writes the 128-bit carry-less product of the 64-bit values `a1:a0` and
  /// `b1:b0` to [out], least significant word first.
  void _multiply64(int a0, int a1, int b0, int b1, Uint32List out) {
    _multiply32(a0, b0);
    final lowLow = _wordLow;
    final lowHigh = _wordHigh;
    _multiply32(a1, b1);
    final highLow = _wordLow;
    final highHigh = _wordHigh;
    _multiply32(a0 ^ a1, b0 ^ b1);
    final middleLow = _wordLow ^ lowLow ^ highLow;
    final middleHigh = _wordHigh ^ lowHigh ^ highHigh;
    out[0] = lowLow;
    out[1] = lowHigh ^ middleLow;
    out[2] = highLow ^ middleHigh;
    out[3] = highHigh;
  }

  /// Computes the 64-bit carry-less product of two 32-bit words and leaves
  /// its halves in [_wordLow] and [_wordHigh].
  ///
  /// Each bit of [b] selects a copy of [a] through a mask of all ones or
  /// zero, and the copy is shifted into place. The loop runs 32 times for
  /// every input.
  void _multiply32(int a, int b) {
    var low = a & -(b & 1) & 0xffffffff;
    var high = 0;
    for (var i = 1; i < 32; i++) {
      final term = a & -((b >>> i) & 1) & 0xffffffff;
      low ^= (term << i) & 0xffffffff;
      high ^= term >>> (32 - i);
    }
    _wordLow = low;
    _wordHigh = high;
  }
}

/// A version of `GhashKey` written for 1.3.0 and not released: each bit of
/// the block selected one of 32 copies of H shifted by 0 to 31 bits. Its
/// fixed case was flagged on an AMD EPYC 9V74. Kept to compare with the
/// package, for risk R-17.
final class BlockMaskGhashKey {
  /// Prepares multiplication by the 16-byte hash subkey [h].
  BlockMaskGhashKey(Uint8List h) {
    final view = ByteData.sublistView(h);
    final h0 = view.getUint32(12);
    final h1 = view.getUint32(8);
    final h2 = view.getUint32(4);
    final h3 = view.getUint32(0);
    final shifted = _shifted;
    for (var i = 0; i < 32; i++) {
      // H shifted up by i bits takes five words. The shift by 32 - i is
      // left out for i = 0, where it would move a whole word.
      final carry = i == 0 ? 0 : 32 - i;
      final words = [
        h0 << i,
        (h1 << i) | (carry == 0 ? 0 : h0 >>> carry),
        (h2 << i) | (carry == 0 ? 0 : h1 >>> carry),
        (h3 << i) | (carry == 0 ? 0 : h2 >>> carry),
        carry == 0 ? 0 : h3 >>> carry,
      ];
      for (var j = 0; j < 5; j++) {
        shifted[5 * i + j] = words[j] & 0xffffffff;
      }
    }
  }

  // H shifted up by i bits, as five words least significant first, at
  // 5 * i to 5 * i + 4.
  final Uint32List _shifted = Uint32List(160);

  final Uint32List _product = Uint32List(8);

  /// Replaces the 16-byte block [y] with `y * H`.
  void multiply(Uint8List y) {
    final view = ByteData.sublistView(y);
    final a0 = view.getUint32(12);
    final a1 = view.getUint32(8);
    final a2 = view.getUint32(4);
    final a3 = view.getUint32(0);

    // Bit i of word k of the block adds H shifted up by 32 * k + i bits.
    // One pass over i serves the four words, which share the copy of H.
    final shifted = _shifted;
    var c0 = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0, c5 = 0, c6 = 0, c7 = 0;
    for (var i = 0; i < 32; i++) {
      final m0 = -((a0 >>> i) & 1);
      final m1 = -((a1 >>> i) & 1);
      final m2 = -((a2 >>> i) & 1);
      final m3 = -((a3 >>> i) & 1);
      final s0 = shifted[5 * i];
      final s1 = shifted[5 * i + 1];
      final s2 = shifted[5 * i + 2];
      final s3 = shifted[5 * i + 3];
      final s4 = shifted[5 * i + 4];
      c0 ^= s0 & m0;
      c1 ^= (s1 & m0) ^ (s0 & m1);
      c2 ^= (s2 & m0) ^ (s1 & m1) ^ (s0 & m2);
      c3 ^= (s3 & m0) ^ (s2 & m1) ^ (s1 & m2) ^ (s0 & m3);
      c4 ^= (s4 & m0) ^ (s3 & m1) ^ (s2 & m2) ^ (s1 & m3);
      c5 ^= (s4 & m1) ^ (s3 & m2) ^ (s2 & m3);
      c6 ^= (s4 & m2) ^ (s3 & m3);
      c7 ^= s4 & m3;
    }
    // GCM numbers the bits of a block from the most significant end. Read
    // as ordinary integers the operands are therefore bit-reversed, and so
    // is their 255-bit product, which has to move up by one bit to line up
    // with the 256-bit result.
    final z = _product;
    z[0] = c0 << 1;
    z[1] = (c1 << 1) | (c0 >>> 31);
    z[2] = (c2 << 1) | (c1 >>> 31);
    z[3] = (c3 << 1) | (c2 >>> 31);
    z[4] = (c4 << 1) | (c3 >>> 31);
    z[5] = (c5 << 1) | (c4 >>> 31);
    z[6] = (c6 << 1) | (c5 >>> 31);
    z[7] = (c7 << 1) | (c6 >>> 31);

    // Reduce modulo x^128 + x^7 + x^2 + x + 1. The low four words hold the
    // terms x^128 and above. Each folds into the word four places up, and
    // the bits that fall off the end go to the word three places up.
    for (var i = 0; i < 4; i++) {
      final word = z[i];
      z[i + 4] ^= word ^ (word >>> 1) ^ (word >>> 2) ^ (word >>> 7);
      z[i + 3] ^= (word << 31) ^ (word << 30) ^ (word << 25);
    }

    view
      ..setUint32(0, z[7])
      ..setUint32(4, z[6])
      ..setUint32(8, z[5])
      ..setUint32(12, z[4]);
  }
}

/// Cases that take GHASH multiplication apart, for risk R-17.
///
/// Every case draws each class from 32 blocks of its own and multiplies one
/// block 128 times per measurement, like the case of the main check.
List<TimingCase> buildGhashDiagnosis() {
  const poolSize = 32;
  final hashKey = randomBytes(16);
  final package = GhashKey(hashKey);
  final previous = MultipliedGhashKey(hashKey);
  final shiftAndMask = ShiftAndMaskGhashKey(hashKey);
  final blockMask = BlockMaskGhashKey(hashKey);

  // The copies must give the same product, or the comparison is void.
  for (var round = 0; round < 1000; round++) {
    final block = randomBytes(16);
    final expected = Uint8List.fromList(block);
    final actual = Uint8List.fromList(block);
    final actual120 = Uint8List.fromList(block);
    final actualBlockMask = Uint8List.fromList(block);
    package.multiply(expected);
    previous.multiply(actual);
    shiftAndMask.multiply(actual120);
    blockMask.multiply(actualBlockMask);
    for (var i = 0; i < 16; i++) {
      if (expected[i] != actual[i]) {
        throw StateError('The copy of 1.1.3 gives another product');
      }
      if (expected[i] != actual120[i]) {
        throw StateError('The copy of 1.2.0 gives another product');
      }
      if (expected[i] != actualBlockMask[i]) {
        throw StateError('The unreleased version gives another product');
      }
    }
  }

  List<Uint8List> pool(Uint8List Function() block) => [
    for (var i = 0; i < poolSize; i++) block(),
  ];
  final zeroBlocks = pool(() => Uint8List(16));
  final fixedBlock = randomBytes(16);
  final fixedBlocks = pool(() => Uint8List.fromList(fixedBlock));
  final randomA = pool(() => randomBytes(16));
  final randomB = pool(() => randomBytes(16));

  final input = Uint8List(16);
  final block = Uint8List(16);

  TimingCase multiplied(
    String name,
    String classA,
    String classB,
    List<Uint8List> poolA,
    List<Uint8List> poolB,
    void Function(Uint8List) multiply, {
    String? information,
  }) => TimingCase(
    name,
    classA: classA,
    classB: classB,
    samples: 20000,
    information: information,
    prepare: (inputClass) {
      final index = random.nextInt(poolSize);
      input.setAll(0, inputClass == 0 ? poolA[index] : poolB[index]);
    },
    run: () {
      for (var round = 0; round < 128; round++) {
        block.setAll(0, input);
        multiply(block);
      }
      sink ^= block[0];
    },
  );

  const previousInformation = 'code of 1.1.3, kept to compare';
  return [
    multiplied(
      'GHASH multiplication of the package',
      'all-zero block',
      'random blocks',
      zeroBlocks,
      randomA,
      package.multiply,
    ),
    multiplied(
      'GHASH multiplication, null case',
      'random blocks',
      'other random blocks',
      randomA,
      randomB,
      package.multiply,
    ),
    multiplied(
      'GHASH multiplication, fixed case',
      'one fixed random block',
      'random blocks',
      fixedBlocks,
      randomA,
      package.multiply,
    ),
    multiplied(
      'GHASH multiplication of 1.1.3',
      'all-zero block',
      'random blocks',
      zeroBlocks,
      randomA,
      previous.multiply,
      information: previousInformation,
    ),
    multiplied(
      'GHASH multiplication of 1.1.3, fixed case',
      'one fixed random block',
      'random blocks',
      fixedBlocks,
      randomA,
      previous.multiply,
      information: previousInformation,
    ),
    multiplied(
      'GHASH multiplication of 1.2.0, fixed case',
      'one fixed random block',
      'random blocks',
      fixedBlocks,
      randomA,
      shiftAndMask.multiply,
      information: 'code of 1.2.0, kept to compare',
    ),
    multiplied(
      'GHASH multiplication with masks from the block, fixed case',
      'one fixed random block',
      'random blocks',
      fixedBlocks,
      randomA,
      blockMask.multiply,
      information: 'unreleased version, kept to compare',
    ),
  ];
}

void main(List<String> arguments) {
  final diagnosis = arguments.contains('--diagnose-pem');
  final ghash = arguments.contains('--diagnose-ghash');
  stdout
    ..writeln('Statistical timing check, threshold |t| < $threshold')
    ..writeln('${Platform.operatingSystem} ${Platform.version}')
    ..writeln();

  var failed = false;
  final rows = <String>[];
  final cases = diagnosis
      ? buildPemDiagnosis()
      : (ghash ? buildGhashDiagnosis() : buildCases());
  for (final timingCase in cases) {
    final result = measure(timingCase);
    final flagged = result.t.abs() >= threshold;
    final information = timingCase.information;
    if (information == null && flagged != timingCase.isControl) failed = true;
    final difference =
        100 *
        (result.meanA - result.meanB) /
        ((result.meanA + result.meanB) / 2);
    final String verdict;
    if (timingCase.isControl) {
      verdict = flagged ? 'flagged, as expected' : 'NOT FLAGGED';
    } else if (information != null) {
      verdict = flagged ? 'varies, $information' : 'ok';
    } else {
      verdict = flagged ? 'FLAGGED' : 'ok';
    }
    stdout
      ..writeln(timingCase.name)
      ..writeln('  ${timingCase.classA} against ${timingCase.classB}')
      ..writeln(
        '  t = ${result.t.toStringAsFixed(2).padLeft(7)}   '
        'difference = ${difference.toStringAsFixed(3)}%   $verdict',
      );
    final counts = information == null && flagged != timingCase.isControl;
    final cells = [
      timingCase.name,
      '${timingCase.classA} against ${timingCase.classB}',
      result.t.toStringAsFixed(2),
      '${difference.toStringAsFixed(3)}%',
      verdict,
    ].map((cell) => counts ? '**$cell**' : cell);
    rows.add('| ${cells.join(' | ')} |');
  }

  stdout
    ..writeln()
    ..writeln(
      'ML-DSA-87 signing as a whole is not checked: the number of attempts '
      'of its rejection loop varies by design. One attempt is.',
    )
    ..writeln('sink: $sink');
  writeSummary(
    diagnosis
        ? 'Base64 codec diagnosis'
        : (ghash ? 'GHASH diagnosis' : 'Timing check'),
    failed,
    rows,
  );
  exitCode = failed ? 1 : 0;
}

/// Appends [rows] to the file that GITHUB_STEP_SUMMARY names, under a
/// heading with [title] and the processor model. Does nothing outside
/// GitHub Actions.
void writeSummary(String title, bool failed, List<String> rows) {
  final path = Platform.environment['GITHUB_STEP_SUMMARY'];
  if (path == null || path.isEmpty) return;
  final verdict = failed
      ? 'A case that counts was flagged. It is in bold. A shared runner is '
            'noisy: measure it again before trusting or dismissing it, and '
            'read it before any release.'
      : 'No case that counts was flagged.';
  File(path).writeAsStringSync(
    [
      '### $title',
      '',
      'Processor: ${processorModel()}. Threshold |t| < $threshold.',
      '',
      verdict,
      '',
      '| Case | Classes | t | Difference | Verdict |',
      '| --- | --- | --- | --- | --- |',
      ...rows,
      '',
      '',
    ].join('\n'),
    mode: FileMode.append,
  );
}

/// The model name of the processor on Linux, or a placeholder elsewhere.
String processorModel() {
  try {
    for (final line in File('/proc/cpuinfo').readAsLinesSync()) {
      if (line.startsWith('model name')) {
        return line.substring(line.indexOf(':') + 1).trim();
      }
    }
  } on FileSystemException {
    // Not Linux.
  }
  return 'not known';
}
