import 'dart:typed_data';

import 'package:test/test.dart';

import 'hex.dart';

/// Multiplies the number of rounds of every fuzz test.
///
/// The default keeps the suite fast. A longer run is one flag away:
///
/// ```sh
/// dart -Dcnsa.fuzzScale=50 test/fuzz/decoder_fuzz_test.dart
/// ```
const int fuzzScale = int.fromEnvironment('cnsa.fuzzScale', defaultValue: 1);

/// A small deterministic random number generator (xorshift32).
///
/// `Random(seed)` of `dart:math` does not promise the same sequence on every
/// platform and SDK release. This one does, so a failing round can be
/// reproduced anywhere from the seed and the round number.
final class FuzzRandom {
  /// Creates a generator from a non-zero 32-bit [seed].
  FuzzRandom(int seed) : _state = seed & 0xffffffff {
    if (_state == 0) throw ArgumentError.value(seed, 'seed', 'Must not be 0');
  }

  int _state;

  /// The next 32-bit value.
  int nextUint32() {
    var x = _state;
    x ^= (x << 13) & 0xffffffff;
    x ^= x >>> 17;
    x ^= (x << 5) & 0xffffffff;
    return _state = x;
  }

  /// A value from 0 up to, but not including, [bound].
  int below(int bound) => nextUint32() % bound;

  /// Whether a coin with one chance in [sides] came up.
  bool oneIn(int sides) => below(sides) == 0;

  /// [length] random bytes.
  Uint8List bytes(int length) {
    final bytes = Uint8List(length);
    for (var i = 0; i < length; i++) {
      bytes[i] = nextUint32() >>> 24;
    }
    return bytes;
  }
}

/// Byte values that sit on the boundaries decoders care about: the DER tags
/// and length prefixes of this package, and the extremes of a byte.
const List<int> _interestingBytes = [
  0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x83, 0x84, 0xfe, 0xff, //
  0x02, 0x03, 0x04, 0x06, 0x30, 0xa0,
];

/// Code units that sit on the boundaries of a PEM parser: the characters of
/// the armor, whitespace of several kinds, the Base64 alphabet and its
/// neighbours, and units outside ASCII, including a lone surrogate.
const List<int> _interestingUnits = [
  0x2d, 0x3d, 0x0a, 0x0d, 0x20, 0x09, 0x00, 0x2b, 0x2f, 0x41, 0x5a, 0x61, //
  0x7a, 0x30, 0x39, 0x40, 0x5b, 0x60, 0x7b, 0x2e, 0x5f, 0x7f, 0x80, 0xa0, //
  0xe9, 0x2028, 0xd800, 0xffff,
];

/// Returns a damaged copy of [valid] that always differs from it.
///
/// One to three edits are stacked: a bit flip, a replaced byte, a cut, an
/// extension, a removed or inserted range, an overwritten range or a
/// repeated range. One input in 24 is pure noise instead.
///
/// When [focusLength] is positive, half of the edits land in the
/// [focusLength] bytes that start at [focusStart]. That is how a test aims
/// at a header or a trailer of a long input.
Uint8List mutateBytes(
  FuzzRandom random,
  Uint8List valid, {
  int focusStart = 0,
  int focusLength = 0,
}) {
  if (random.oneIn(24)) return random.bytes(random.below(160));
  final mutated = _mutate(
    random,
    valid,
    focusStart,
    focusLength,
    () => random.oneIn(2)
        ? _interestingBytes[random.below(_interestingBytes.length)]
        : random.below(256),
  );
  return Uint8List.fromList(mutated);
}

/// Returns a damaged copy of [valid] that always differs from it.
///
/// The edits are those of [mutateBytes], applied to UTF-16 code units. Half
/// of them land in the first or the last 40 units, where a PEM block has its
/// armor.
String mutateText(FuzzRandom random, String valid) {
  final units = valid.codeUnits;
  final atEnd = random.oneIn(2) && units.length > 40;
  final mutated = _mutate(
    random,
    units,
    atEnd ? units.length - 40 : 0,
    40,
    () => random.oneIn(4)
        ? 0x20 + random.below(0x5f)
        : _interestingUnits[random.below(_interestingUnits.length)],
  );
  return String.fromCharCodes(mutated);
}

List<int> _mutate(
  FuzzRandom random,
  List<int> valid,
  int focusStart,
  int focusLength,
  int Function() value,
) {
  final units = List<int>.of(valid);

  int position() {
    if (units.isEmpty) return 0;
    if (focusLength > 0 && focusStart < units.length && random.oneIn(2)) {
      final available = units.length - focusStart;
      return focusStart +
          random.below(focusLength < available ? focusLength : available);
    }
    return random.below(units.length);
  }

  final edits = 1 + random.below(3);
  for (var edit = 0; edit < edits; edit++) {
    final at = position();
    final span = 1 + random.below(8);
    switch (random.below(9)) {
      case 0 when units.isNotEmpty:
        units[at] ^= 1 << random.below(8);
      case 1 when units.isNotEmpty:
        units[at] = value();
      case 2:
        units.removeRange(at, units.length);
      case 3:
        units.addAll([for (var i = 0; i < span; i++) value()]);
      case 4 when units.isNotEmpty:
        units.removeRange(
          at,
          at + span < units.length ? at + span : units.length,
        );
      case 5:
        units.insertAll(at, [for (var i = 0; i < span; i++) value()]);
      case 6 when units.isNotEmpty:
        for (var i = at; i < at + span && i < units.length; i++) {
          units[i] = value();
        }
      case 7 when units.isNotEmpty:
        final end = at + span < units.length ? at + span : units.length;
        units.insertAll(at, units.sublist(at, end));
      default:
        units.add(value());
    }
  }

  // An edit can undo another one. The result must still be a damaged input.
  if (_sameUnits(units, valid)) {
    if (units.isEmpty) {
      units.add(value());
    } else {
      units[position()] ^= 1;
    }
  }
  return units;
}

bool _sameUnits(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

/// What a decoder did with one fuzzed input.
enum FuzzReaction {
  /// It returned a value.
  accepted,

  /// It threw the exception its documentation names.
  rejected,
}

/// Counts the reactions of one fuzz test.
final class FuzzTally {
  /// Number of inputs the decoder accepted.
  int accepted = 0;

  /// Number of inputs the decoder rejected with its documented exception.
  int rejected = 0;

  /// Runs [decode] on [input] and records the reaction.
  ///
  /// Returns the decoded value, or `null` if the decoder threw an error for
  /// which [isDocumented] holds. Any other error fails the test and prints
  /// the input, so the round can be replayed.
  T? run<T extends Object>(
    Object input,
    T Function() decode,
    bool Function(Object error) isDocumented,
  ) {
    final T value;
    try {
      value = decode();
    } catch (error, stackTrace) {
      if (isDocumented(error)) {
        rejected++;
        return null;
      }
      fail(
        'Undocumented reaction ${error.runtimeType}: $error\n'
        'Input: ${describeFuzzInput(input)}\n$stackTrace',
      );
    }
    accepted++;
    return value;
  }
}

/// Prints a fuzzed input as hexadecimal: bytes as they are, text as its
/// UTF-16 code units.
String describeFuzzInput(Object input) => switch (input) {
  final Uint8List bytes => 'bytes ${hexEncode(bytes)}',
  final String text =>
    'code units ${text.codeUnits.map((u) => u.toRadixString(16)).join(' ')}',
  _ => '$input',
};

/// Declares a test that calls [round] `rounds * fuzzScale` times with a
/// generator seeded with [seed], then hands the tally to [check].
void fuzzTest(
  String name, {
  required int seed,
  required int rounds,
  required void Function(FuzzRandom random, FuzzTally tally) round,
  void Function(FuzzTally tally)? check,
}) {
  test(name, timeout: const Timeout(Duration(minutes: 2 * fuzzScale)), () {
    final random = FuzzRandom(seed);
    final tally = FuzzTally();
    final total = rounds * fuzzScale;
    for (var i = 0; i < total; i++) {
      try {
        round(random, tally);
      } on TestFailure catch (failure) {
        fail('Round $i of $total, seed $seed.\n${failure.message}');
      }
    }
    check?.call(tally);
  });
}

/// One element of a DER structure, kept as a tree so that it can be edited
/// and written back with lengths that still add up.
final class _DerNode {
  _DerNode(this.tag, this.content, this.children);

  int tag;

  /// The content of a primitive element.
  List<int> content;

  /// The elements inside a constructed one, or `null` for a primitive.
  List<_DerNode>? children;

  /// Bytes that follow the children inside the element.
  List<int> trailer = const [];

  /// How the length is written. 0 is the DER form.
  int lengthForm = 0;

  List<int> encode() {
    final inner = children;
    final body = inner == null
        ? content
        : [for (final child in inner) ...child.encode(), ...trailer];
    final length = body.length;
    final header = switch (lengthForm) {
      // One byte more than DER allows.
      1 when length < 0x80 => [0x81, length],
      1 when length < 0x100 => [0x82, 0, length],
      1 => [0x83, 0, length >> 8, length & 0xff],
      // The indefinite form of BER.
      2 => [0x80],
      // A length that disagrees with the content.
      3 => _shortestLength(length + 1),
      4 when length > 0 => _shortestLength(length - 1),
      _ => _shortestLength(length),
    };
    return [tag, ...header, ...body];
  }

  static List<int> _shortestLength(int length) => switch (length) {
    < 0x80 => [length],
    < 0x100 => [0x81, length],
    < 0x10000 => [0x82, length >> 8, length & 0xff],
    _ => [0x83, length >> 16, (length >> 8) & 0xff, length & 0xff],
  };
}

/// Parses [data] as a run of DER elements, or returns `null` if it is not
/// one. Sequences are opened, and so are octet strings that wrap another
/// element, which is how PKCS #8 carries a private key.
List<_DerNode>? _parseDer(List<int> data) {
  final nodes = <_DerNode>[];
  var offset = 0;
  while (offset < data.length) {
    if (data.length - offset < 2) return null;
    final tag = data[offset++];
    var length = data[offset++];
    if (length >= 0x80) {
      final byteCount = length & 0x7f;
      if (byteCount == 0 || byteCount > 2) return null;
      if (data.length - offset < byteCount) return null;
      length = 0;
      for (var i = 0; i < byteCount; i++) {
        length = (length << 8) | data[offset++];
      }
    }
    if (length > data.length - offset) return null;
    final content = data.sublist(offset, offset + length);
    offset += length;

    final wrapsAnElement =
        tag == 0x04 &&
        content.isNotEmpty &&
        const [0x30, 0x04, 0x80].contains(content[0]);
    final children = tag == 0x30 || wrapsAnElement ? _parseDer(content) : null;
    nodes.add(_DerNode(tag, content, children));
  }
  return nodes;
}

/// Returns a damaged copy of the DER structure [valid].
///
/// Unlike [mutateBytes], the edits are made to the tree of elements and the
/// lengths are recomputed, so the damage reaches the inside of nested
/// elements: extra bytes after the last field, a changed tag, a missing,
/// repeated or added field, an extra wrapper, an emptied element, altered
/// content, or a length in a form DER forbids. The result is usually not
/// valid DER, and now and then it is a valid encoding of another value.
Uint8List mutateDerStructure(FuzzRandom random, Uint8List valid) {
  final roots = _parseDer(valid);
  if (roots == null) throw ArgumentError('The input is not valid DER');
  final top = _DerNode(0x30, const [], roots);

  final edits = 1 + random.below(2);
  for (var edit = 0; edit < edits; edit++) {
    final nodes = <_DerNode>[];
    void collect(_DerNode node) {
      nodes.add(node);
      node.children?.forEach(collect);
    }

    roots.forEach(collect);
    if (nodes.isEmpty) break;
    final node = nodes[random.below(nodes.length)];
    final parent = [
      top,
      ...nodes,
    ].firstWhere((candidate) => candidate.children?.contains(node) ?? false);
    final siblings = parent.children!;
    final index = siblings.indexOf(node);
    final children = node.children;
    List<int> noise(int most) => random.bytes(1 + random.below(most));

    switch (random.below(12)) {
      case 0 when children != null:
        node.trailer = noise(4);
      case 0:
        node.content = [...node.content, ...noise(4)];
      case 1:
        node.tag = _interestingBytes[random.below(_interestingBytes.length)];
      case 2 when children == null:
        node.content = random.bytes(
          random.oneIn(2) ? node.content.length : random.below(70),
        );
      case 3:
        siblings.removeAt(index);
      case 4:
        siblings.insert(index, node);
      case 5 when index + 1 < siblings.length:
        siblings[index] = siblings[index + 1];
        siblings[index + 1] = node;
      case 6:
        node.lengthForm = 1 + random.below(4);
      case 7:
        siblings[index] = _DerNode(0x30, const [], [node]);
      case 8 when children != null:
        children.clear();
      case 8:
        node.content = const [];
      case 9 when children == null && node.content.isNotEmpty:
        final content = List<int>.of(node.content);
        content[random.below(content.length)] ^= 1 << random.below(8);
        node.content = content;
      case 10:
        siblings.insert(
          index,
          _DerNode(
            _interestingBytes[random.below(_interestingBytes.length)],
            random.bytes(random.below(5)),
            null,
          ),
        );
      default:
        node.content = [...noise(4), ...node.content];
        if (children != null) {
          children.insert(0, _DerNode(0x04, noise(4), null));
        }
    }
  }
  return Uint8List.fromList([for (final root in roots) ...root.encode()]);
}
