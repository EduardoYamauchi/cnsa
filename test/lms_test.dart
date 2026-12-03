// The parameter sets of LMS carry the name of their hash function.
// cnsa-audit: ignore-file

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import 'support/hex.dart';
import 'support/lms_vectors.dart';

/// Hash output length by LM-OTS type code, written out independently of the
/// library.
const _oneTimeHashLength = {
  0x01: 32, 0x02: 32, 0x03: 32, 0x04: 32, //
  0x05: 24, 0x06: 24, 0x07: 24, 0x08: 24, //
  0x09: 32, 0x0a: 32, 0x0b: 32, 0x0c: 32, //
  0x0d: 24, 0x0e: 24, 0x0f: 24, 0x10: 24, //
};

/// Number of hash chains by LM-OTS type code (RFC 8554, table 1, and
/// RFC 9858, table 1).
const _chainCount = {
  0x01: 265, 0x02: 133, 0x03: 67, 0x04: 34, //
  0x05: 200, 0x06: 101, 0x07: 51, 0x08: 26, //
  0x09: 265, 0x0a: 133, 0x0b: 67, 0x0c: 34, //
  0x0d: 200, 0x0e: 101, 0x0f: 51, 0x10: 26, //
};

/// Node length and tree height by LMS type code (RFC 8554, table 2, and
/// RFC 9858, table 2).
const _tree = {
  0x05: (32, 5), 0x06: (32, 10), 0x07: (32, 15), 0x08: (32, 20), //
  0x09: (32, 25), 0x0a: (24, 5), 0x0b: (24, 10), 0x0c: (24, 15), //
  0x0d: (24, 20), 0x0e: (24, 25), 0x0f: (32, 5), 0x10: (32, 10), //
  0x11: (32, 15), 0x12: (32, 20), 0x13: (32, 25), 0x14: (24, 5), //
  0x15: (24, 10), 0x16: (24, 15), 0x17: (24, 20), 0x18: (24, 25), //
};

int _uint32(Uint8List bytes, int offset) =>
    ByteData.sublistView(bytes).getUint32(offset);

/// Length of the LMS signature that starts at [offset] of [bytes].
int _signatureLength(Uint8List bytes, int offset) {
  final oneTimeType = _uint32(bytes, offset + 4);
  final typeOffset =
      offset +
      8 +
      _oneTimeHashLength[oneTimeType]! * (_chainCount[oneTimeType]! + 1);
  final (nodeLength, height) = _tree[_uint32(bytes, typeOffset)]!;
  return typeOffset + 4 + nodeLength * height - offset;
}

/// The chain of LMS verifications that an HSS signature stands for
/// (RFC 8554, section 6.3): each key signs the next public key and the last
/// key signs the message.
List<({Uint8List publicKey, Uint8List message, Uint8List signature})> _unwrap(
  HssTestCase testCase,
) {
  final hssPublicKey = hexDecode(testCase.publicKey);
  final hssSignature = hexDecode(testCase.signature);
  final signedKeys = _uint32(hssSignature, 0);
  if (_uint32(hssPublicKey, 0) != signedKeys + 1) {
    throw StateError('${testCase.name}: the level counts do not match');
  }

  final steps =
      <({Uint8List publicKey, Uint8List message, Uint8List signature})>[];
  var publicKey = hssPublicKey.sublist(4);
  var offset = 4;
  for (var level = 0; level < signedKeys; level++) {
    final length = _signatureLength(hssSignature, offset);
    final signature = hssSignature.sublist(offset, offset + length);
    offset += length;
    final (nodeLength, _) = _tree[_uint32(hssSignature, offset)]!;
    final nextKey = hssSignature.sublist(offset, offset + 24 + nodeLength);
    offset += nextKey.length;
    steps.add((publicKey: publicKey, message: nextKey, signature: signature));
    publicKey = nextKey;
  }
  steps.add((
    publicKey: publicKey,
    message: hexDecode(testCase.message),
    signature: hssSignature.sublist(offset),
  ));
  return steps;
}

void main() {
  final steps = [
    for (final testCase in hssTestCases)
      for (final (index, step) in _unwrap(testCase).indexed)
        (name: '${testCase.name}, level ${index + 1}', step: step),
  ];

  group('Lms.verify accepts the published test cases', () {
    test('there are eight LMS signatures in six test cases', () {
      expect(hssTestCases, hasLength(6));
      expect(steps, hasLength(8));
    });

    for (final (:name, :step) in steps) {
      test(name, () {
        expect(
          Lms.verify(step.publicKey, step.message, step.signature),
          isTrue,
        );
      });
    }

    test('the cases cover SHA-256 and SHAKE256 at both output lengths', () {
      final typeCodes = {
        for (final (name: _, :step) in steps) _uint32(step.publicKey, 0),
      };
      // LMS_SHA256_M32_H5, LMS_SHA256_M32_H10, LMS_SHA256_M24_H5,
      // LMS_SHA256_M24_H20, LMS_SHAKE_M32_H5, LMS_SHAKE_M24_H5.
      expect(typeCodes, containsAll([0x05, 0x06, 0x0a, 0x0d, 0x0f, 0x14]));
    });
  });

  group('Lms.verify rejects', () {
    for (final (:name, :step) in steps) {
      test('changes to $name', () {
        final publicKey = step.publicKey;
        final message = step.message;
        final signature = step.signature;
        final oneTimeType = _uint32(publicKey, 4);
        final n = _oneTimeHashLength[oneTimeType]!;
        final typeOffset = 8 + n * (_chainCount[oneTimeType]! + 1);

        Uint8List flipped(Uint8List bytes, int offset) =>
            Uint8List.fromList(bytes)..[offset] ^= 0x01;

        // A different message.
        expect(Lms.verify(publicKey, flipped(message, 0), signature), isFalse);
        expect(
          Lms.verify(publicKey, Uint8List.fromList([...message, 0]), signature),
          isFalse,
        );

        // One bit in each field of the signature: the leaf number, the
        // LM-OTS type, the randomizer, the first and last chain value, the
        // LMS type, the first and last path node.
        for (final offset in [
          3,
          7,
          8,
          8 + n,
          typeOffset - 1,
          typeOffset + 3,
          typeOffset + 4,
          signature.length - 1,
        ]) {
          expect(
            Lms.verify(publicKey, message, flipped(signature, offset)),
            isFalse,
            reason: 'signature offset $offset',
          );
        }

        // A signature that is too short or too long.
        expect(
          Lms.verify(
            publicKey,
            message,
            signature.sublist(0, signature.length - 1),
          ),
          isFalse,
        );
        expect(
          Lms.verify(publicKey, message, Uint8List.fromList([...signature, 0])),
          isFalse,
        );
        expect(Lms.verify(publicKey, message, Uint8List(0)), isFalse);

        // Another key: a change in the identifier or in the root.
        expect(Lms.verify(flipped(publicKey, 8), message, signature), isFalse);
        expect(
          Lms.verify(
            flipped(publicKey, publicKey.length - 1),
            message,
            signature,
          ),
          isFalse,
        );
      });
    }

    test('a leaf number beyond the size of the tree', () {
      final step = steps.first.step;
      final signature = Uint8List.fromList(step.signature);
      // The tree of this key has 32 leaves.
      ByteData.sublistView(signature).setUint32(0, 32);
      expect(Lms.verify(step.publicKey, step.message, signature), isFalse);
      ByteData.sublistView(signature).setUint32(0, 0xffffffff);
      expect(Lms.verify(step.publicKey, step.message, signature), isFalse);
    });

    test('a signature of another parameter set', () {
      final first = steps[0].step;
      final other = steps.last.step;
      expect(
        Lms.verify(first.publicKey, first.message, other.signature),
        isFalse,
      );
    });
  });

  group('Lms.verify refuses a malformed public key', () {
    final good = steps.first.step.publicKey;

    Uint8List withTypes(int treeType, int oneTimeType, int length) {
      final key = Uint8List(length);
      ByteData.sublistView(key)
        ..setUint32(0, treeType)
        ..setUint32(4, oneTimeType);
      return key;
    }

    final cases = <String, Uint8List>{
      'empty': Uint8List(0),
      'shorter than the type codes': good.sublist(0, 7),
      'one byte short': good.sublist(0, good.length - 1),
      'one byte long': Uint8List.fromList([...good, 0]),
      'unknown LMS type 0x04': withTypes(0x04, 0x04, 56),
      'unknown LMS type 0x19': withTypes(0x19, 0x04, 56),
      'unknown LM-OTS type 0x00': withTypes(0x05, 0x00, 56),
      'unknown LM-OTS type 0x11': withTypes(0x05, 0x11, 56),
      'SHA-256 tree with SHAKE256 one-time keys': withTypes(0x05, 0x0c, 56),
      'SHAKE256 tree with SHA-256 one-time keys': withTypes(0x0f, 0x04, 56),
      '32-byte tree with 24-byte one-time keys': withTypes(0x05, 0x08, 56),
      '24-byte tree with 32-byte one-time keys': withTypes(0x0a, 0x04, 48),
      'an HSS public key': Uint8List.fromList([0, 0, 0, 1, ...good]),
    };

    for (final MapEntry(key: name, value: publicKey) in cases.entries) {
      test(name, () {
        expect(
          () => Lms.verify(publicKey, Uint8List(0), Uint8List(0)),
          throwsA(isA<InvalidKeyException>()),
        );
      });
    }

    test('every type code of SP 800-208 is known', () {
      for (final MapEntry(key: treeType, value: (nodeLength, _))
          in _tree.entries) {
        for (final MapEntry(key: oneTimeType, value: n)
            in _oneTimeHashLength.entries) {
          final sameHash =
              (treeType < 0x0f) == (oneTimeType < 0x09) && nodeLength == n;
          final key = withTypes(treeType, oneTimeType, 24 + nodeLength);
          if (sameHash) {
            // A well-formed key with an empty signature is just not valid.
            expect(Lms.verify(key, Uint8List(0), Uint8List(0)), isFalse);
          } else {
            expect(
              () => Lms.verify(key, Uint8List(0), Uint8List(0)),
              throwsA(isA<InvalidKeyException>()),
            );
          }
        }
      }
    });
  });
}
