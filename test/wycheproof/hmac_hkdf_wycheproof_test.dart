@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:cnsa/cnsa.dart';
import 'package:test/test.dart';

import '../support/acvp.dart';
import '../support/hex.dart';

/// Runs the Wycheproof file [fileName] for an HMAC whose full tags have
/// [fullLength] bytes.
///
/// The package only gives and accepts full tags. A case with a truncated
/// tag is checked by comparing the tag with the start of the full one.
void hmacCases(
  String fileName,
  int expectedCases,
  int fullLength,
  Uint8List Function(List<int>, List<int>) mac,
  bool Function(List<int>, List<int>, List<int>) verify,
) {
  final groups = loadWycheproofGroups(fileName);
  test('Wycheproof $fileName', () {
    final cases = groups!.expand(casesOf).toList();
    expect(cases, hasLength(expectedCases));
    var invalid = 0;
    for (final testCase in cases) {
      final reason = 'tcId ${testCase['tcId']} (${testCase['comment']})';
      final key = hexDecode(testCase['key']! as String);
      final message = hexDecode(testCase['msg']! as String);
      final tag = hexDecode(testCase['tag']! as String);
      final valid = testCase['result'] == 'valid';
      if (!valid) invalid++;
      final full = mac(key, message);
      expect(
        hexEncode(full.sublist(0, tag.length)) == hexEncode(tag),
        valid,
        reason: reason,
      );
      if (tag.length == fullLength) {
        expect(verify(key, message, tag), valid, reason: reason);
      } else {
        expect(verify(key, message, tag), isFalse, reason: reason);
      }
    }
    expect(invalid, greaterThan(0));
  }, skip: groups == null ? missingWycheproofVectors : null);
}

/// Runs the Wycheproof file [fileName] for an HKDF with [maxLength].
void hkdfCases(
  String fileName,
  int expectedCases,
  int maxLength,
  Uint8List Function(List<int>, int, {List<int>? salt, List<int> info}) derive,
) {
  final groups = loadWycheproofGroups(fileName);
  test('Wycheproof $fileName', () {
    final cases = groups!.expand(casesOf).toList();
    expect(cases, hasLength(expectedCases));
    var invalid = 0;
    for (final testCase in cases) {
      final reason = 'tcId ${testCase['tcId']} (${testCase['comment']})';
      final inputKeyMaterial = hexDecode(testCase['ikm']! as String);
      final salt = hexDecode(testCase['salt']! as String);
      final info = hexDecode(testCase['info']! as String);
      final size = testCase['size']! as int;
      Uint8List run() => derive(inputKeyMaterial, size, salt: salt, info: info);
      if (testCase['result'] == 'valid') {
        expect(hexEncode(run()), testCase['okm'], reason: reason);
      } else {
        // The only invalid cases ask for more than 255 blocks.
        expect(size, greaterThan(maxLength), reason: reason);
        expect(run, throwsArgumentError, reason: reason);
        invalid++;
      }
    }
    expect(invalid, greaterThan(0));
  }, skip: groups == null ? missingWycheproofVectors : null);
}

void main() {
  hmacCases(
    'hmac_sha384_test.json',
    174,
    HmacSha384.length,
    HmacSha384.mac,
    HmacSha384.verify,
  );
  hmacCases(
    'hmac_sha512_test.json',
    174,
    HmacSha512.length,
    HmacSha512.mac,
    HmacSha512.verify,
  );
  hkdfCases(
    'hkdf_sha384_test.json',
    83,
    HkdfSha384.maxLength,
    HkdfSha384.derive,
  );
  hkdfCases(
    'hkdf_sha512_test.json',
    83,
    HkdfSha512.maxLength,
    HkdfSha512.derive,
  );
}
