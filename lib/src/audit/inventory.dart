// The tables below name the very algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'rules.dart';
import 'scanner.dart';

/// What a public-key algorithm is used for.
enum CryptoUse {
  /// Agreeing on or transporting a shared secret.
  keyEstablishment('key-establishment', 'Key establishment'),

  /// Signing and verifying.
  signature('signature', 'Signatures'),

  /// The name does not say: RSA and a bare curve name serve both purposes.
  unspecified('unspecified', 'Use not visible in the name');

  const CryptoUse(this.jsonName, this.heading);

  /// The value of the `use` field in the JSON report.
  final String jsonName;

  /// The heading of the group in the text report.
  final String heading;
}

/// One place where the source names a public-key algorithm.
final class InventoryLocation {
  /// Creates a location.
  const InventoryLocation({
    required this.path,
    required this.line,
    required this.column,
    required this.match,
  });

  /// Path of the file.
  final String path;

  /// Line number, starting at 1.
  final int line;

  /// Column number, starting at 1.
  final int column;

  /// The text that named the algorithm.
  final String match;
}

/// One public-key algorithm of a project, with every place that names it.
final class InventoryEntry {
  /// Creates an entry.
  InventoryEntry({
    required this.algorithm,
    required this.use,
    required this.inCnsa2,
    required List<String> rules,
    required List<InventoryLocation> locations,
  }) : rules = List.unmodifiable(rules),
       locations = List.unmodifiable(locations);

  /// The name of the algorithm, with its curve or key size when the source
  /// shows one, as in `P-256` or `RSA-2048`.
  final String algorithm;

  /// What the algorithm is used for, as far as its name says.
  final CryptoUse use;

  /// Whether the algorithm is part of CNSA 2.0.
  final bool inCnsa2;

  /// The identifiers of the audit rules that reported these places, sorted.
  /// Empty for an algorithm that no rule reports.
  final List<String> rules;

  /// Where the source names the algorithm, in the order of the report.
  final List<InventoryLocation> locations;

  /// Number of places that name the algorithm.
  int get count => locations.length;
}

/// The kind of the sightings that come from certificates and key files.
const String keyFileKind = 'key-file';

/// A name in the source that the inventory records and that is not a
/// finding: an algorithm of CNSA 2.0, a key size that tells one use of RSA
/// or Diffie-Hellman from another, or the key of a certificate or key file.
final class InventorySighting {
  /// Creates a sighting.
  const InventorySighting({
    required this.kind,
    required this.path,
    required this.line,
    required this.column,
    required this.match,
    this.algorithm,
    this.use,
    this.inCnsa2 = false,
  });

  /// Which of the inventory patterns matched.
  final String kind;

  /// Path of the file, as given to [scanForInventory].
  final String path;

  /// Line number, starting at 1.
  final int line;

  /// Column number, starting at 1.
  final int column;

  /// The text that matched.
  final String match;

  /// The algorithm, for a sighting that already knows it, as one from a
  /// key file does. `null` when the inventory derives it from [match].
  final String? algorithm;

  /// What [algorithm] is used for. Set together with [algorithm].
  final CryptoUse? use;

  /// Whether [algorithm] is part of CNSA 2.0.
  final bool inCnsa2;
}

const String _start = r'(?<![A-Za-z0-9])';

/// The names the inventory reads in addition to the audit rules: the kind
/// of sighting, its pattern and, where the pattern is long, a cheap test
/// that every line with a match passes.
final List<(String, RegExp, RegExp?)> _sightingPatterns = [
  ('ml-kem-1024', RegExp(r'ml[-_ ]?kem[-_ ]?1024', caseSensitive: false), null),
  (
    'ml-dsa-87',
    RegExp(r'ml[-_ ]?dsa[-_ ]?87(?![0-9])', caseSensitive: false),
    null,
  ),
  // The word LMS alone is not read: in an application it is more often a
  // learning management system than a signature scheme.
  (
    'lms',
    RegExp(
      '${_start}lms[-_]?sha(?:256|ke)|${_start}lmots|hss[-_/ ]?lms|'
      '${_start}lms\\.verify',
      caseSensitive: false,
    ),
    RegExp('lms|lmots', caseSensitive: false),
  ),
  ('xmss', RegExp('xmss', caseSensitive: false), null),
  (
    'rsa-size',
    RegExp(rsaKeySizePattern('3072|4096|6144|7680|8192|15360')),
    RegExp('rsa', caseSensitive: false),
  ),
  (
    'dh-size',
    RegExp(
      '$_start(?:modp|ffdhe)[-_ ]?(?:3072|4096|6144|8192)(?![0-9])|'
      'diffie[-_ ]?hellman[-_ ]?group[-_ ]?1[5-8](?![0-9])',
      caseSensitive: false,
    ),
    RegExp('modp|ffdhe|diffie', caseSensitive: false),
  ),
];

/// Reads the Dart source [content] for the names that belong in the
/// inventory and that [scanSource] does not report.
///
/// It reads the same lines as [scanSource]: comments are skipped and the
/// ignore comments apply.
List<InventorySighting> scanForInventory(String path, String content) {
  final sightings = <InventorySighting>[];
  for (final (line, code) in auditedLines(content)) {
    for (final (kind, pattern, gate) in _sightingPatterns) {
      if (gate != null && !gate.hasMatch(code)) continue;
      for (final match in pattern.allMatches(code)) {
        sightings.add(
          InventorySighting(
            kind: kind,
            path: path,
            line: line,
            column: match.start + 1,
            match: match.group(0)!,
          ),
        );
      }
    }
  }
  return sightings;
}

/// Which general rule a more specific rule or sighting says more about.
///
/// A place reported by both is one use of one algorithm. The inventory
/// keeps the specific name and lists both rules.
const Map<String, Set<String>> _refines = {
  'eddsa': {'curve25519'},
  'other-curve': {'curve25519', 'elliptic-curve'},
  'dh-short-group': {'diffie-hellman'},
  'dh-size': {'diffie-hellman'},
  'rsa-short-key': {'rsa'},
  'rsa-size': {'rsa'},
};

/// The kinds whose match can be a number apart from the name it belongs to.
/// They speak for every `rsa` finding of their line.
const Set<String> _wholeLine = {'rsa-short-key', 'rsa-size'};

/// The algorithms of the packages that `dependency-outside-suite` reports,
/// for the packages built around public-key algorithms.
const Map<String, List<(String, CryptoUse)>> _packageAlgorithms = {
  'bls_dart': [('BLS signatures', CryptoUse.signature)],
  'bls_signatures_ffi': [('BLS signatures', CryptoUse.signature)],
  'curve25519': [('X25519', CryptoUse.keyEstablishment)],
  'dh': [('Diffie-Hellman', CryptoUse.keyEstablishment)],
  'diffie_hellman': [('Diffie-Hellman', CryptoUse.keyEstablishment)],
  'ecdsa': [('ECDSA', CryptoUse.signature)],
  'ed25519': [('Ed25519', CryptoUse.signature)],
  'ed25519_dart': [('Ed25519', CryptoUse.signature)],
  'ed25519_edwards': [('Ed25519', CryptoUse.signature)],
  'ed25519_hd_key': [('Ed25519', CryptoUse.signature)],
  'elliptic': [('Elliptic curve', CryptoUse.unspecified)],
  'fast_rsa': [('RSA', CryptoUse.unspecified)],
  'kyber': [('Kyber', CryptoUse.keyEstablishment)],
  'pinenacl': [
    ('X25519', CryptoUse.keyEstablishment),
    ('Ed25519', CryptoUse.signature),
  ],
  'post_quantum': [
    ('Kyber', CryptoUse.keyEstablishment),
    ('Dilithium', CryptoUse.signature),
  ],
  'rsa': [('RSA', CryptoUse.unspecified)],
  'rsa_encrypt': [('RSA', CryptoUse.unspecified)],
  'rsa_util': [('RSA', CryptoUse.unspecified)],
  'secp256k1': [('secp256k1', CryptoUse.unspecified)],
  'secp256r1': [('P-256', CryptoUse.unspecified)],
  'simple_rsa': [('RSA', CryptoUse.unspecified)],
  'tweetnacl': [
    ('X25519', CryptoUse.keyEstablishment),
    ('Ed25519', CryptoUse.signature),
  ],
  'x25519': [('X25519', CryptoUse.keyEstablishment)],
  'xkyber_crypto': [('Kyber', CryptoUse.keyEstablishment)],
};

/// The kinds of sighting that name an algorithm of CNSA 2.0.
const Set<String> _suiteKinds = {'ml-kem-1024', 'ml-dsa-87', 'lms', 'xmss'};

final RegExp _digits = RegExp('[0-9]+');

/// The last number in [text], or `null` when it has none.
String? _lastNumber(String text) => _digits.allMatches(text).lastOrNull?[0];

/// The size in bits of the Diffie-Hellman group that [match] names.
String _groupBits(String match) {
  final number = _lastNumber(match)!;
  final name = match.toLowerCase();
  if (!name.contains('group')) return number;
  // SSH numbers its groups in its own way: its group1 is the 1024-bit
  // Oakley Group 2 (RFC 4253, section 8.1). The others follow IKE
  // (RFC 2409, RFC 3526, RFC 5114).
  if (name.startsWith('diffie') && number == '1') return '1024';
  return const {
    '1': '768',
    '2': '1024',
    '5': '1536',
    '14': '2048',
    '15': '3072',
    '16': '4096',
    '17': '6144',
    '18': '8192',
    '22': '1024',
    '23': '2048',
    '24': '2048',
  }[number]!;
}

/// The usual name of the elliptic curve that [match] names.
(String, CryptoUse) _curve(String match) {
  final name = match.toLowerCase();
  if (name.startsWith('x')) {
    return ('X${name.substring(1)}', CryptoUse.keyEstablishment);
  }
  if (name.startsWith('curve')) {
    return ('Curve${name.substring(5)}', CryptoUse.unspecified);
  }
  if (name.startsWith('brainpool')) {
    final size = _lastNumber(name.replaceAll(RegExp(r'[rt]1$'), ''));
    return (
      size == null
          ? 'Brainpool'
          : 'brainpoolP$size${name.substring(name.length - 2)}',
      CryptoUse.unspecified,
    );
  }
  if (name.startsWith('frp')) return ('FRP256v1', CryptoUse.unspecified);
  if (name.startsWith('sect') || name.endsWith('k1')) {
    return (name, CryptoUse.unspecified);
  }
  if (name.startsWith('prime239')) return (name, CryptoUse.unspecified);
  // What is left is a NIST curve under one of its names: P-256, secp256r1,
  // prime256v1, nistp256, K-233, nistb571.
  final size = _lastNumber(name.replaceAll(RegExp(r'[rv]1$'), ''))!;
  final family = name.startsWith('k') || name.startsWith('nistk')
      ? 'K'
      : name.startsWith('b') || name.startsWith('nistb')
      ? 'B'
      : 'P';
  final isNist = const {'192', '224', '256', '384', '521'}.contains(size);
  return (
    family != 'P' || isNist ? '$family-$size' : name,
    CryptoUse.unspecified,
  );
}

/// The pairing-based scheme that [match] names.
(String, CryptoUse) _pairing(String match) {
  final name = match.toLowerCase();
  final digits = name.replaceAll(RegExp('[^0-9]'), '');
  if (name.startsWith('bls')) {
    return digits.isEmpty
        ? ('BLS signatures', CryptoUse.signature)
        : (
            'BLS${digits.substring(0, 2)}-${digits.substring(2)}',
            CryptoUse.unspecified,
          );
  }
  if (name.startsWith('kzg')) return ('KZG', CryptoUse.unspecified);
  if (name.startsWith('groth')) return ('Groth16', CryptoUse.unspecified);
  if (digits.isNotEmpty) {
    return (
      name.startsWith('alt') ? 'alt_bn$digits' : 'BN$digits',
      CryptoUse.unspecified,
    );
  }
  return ('Pairing-based cryptography', CryptoUse.unspecified);
}

/// The algorithm and curve of the JOSE signature algorithm [match]
/// (RFC 7518, section 3.1, and RFC 8812 for ES256K).
(String, CryptoUse) _jose(String match) => (
  switch (match) {
    'ES256' => 'P-256',
    'ES384' => 'P-384',
    'ES512' => 'P-521',
    'ES256K' => 'secp256k1',
    _ => 'RSA',
  },
  CryptoUse.signature,
);

/// The algorithms that a finding of the rule or a sighting of the kind
/// [kind] stands for, given the text [match] it matched. Empty when the
/// rule is not about public-key cryptography.
List<(String, CryptoUse)> _classify(String kind, String match) {
  final name = match.toLowerCase();
  final number = _lastNumber(match);
  return switch (kind) {
    'rsa' => const [('RSA', CryptoUse.unspecified)],
    'rsa-short-key' || 'rsa-size' => [('RSA-$number', CryptoUse.unspecified)],
    'ecdsa' => const [('ECDSA', CryptoUse.signature)],
    'ecdh' => const [('ECDH', CryptoUse.keyEstablishment)],
    'eddsa' => [
      (
        name.contains('25519')
            ? 'Ed25519'
            : name.contains('448')
            ? 'Ed448'
            : 'EdDSA',
        CryptoUse.signature,
      ),
    ],
    'other-curve' || 'elliptic-curve' => [_curve(match)],
    'diffie-hellman' => const [('Diffie-Hellman', CryptoUse.keyEstablishment)],
    'dh-short-group' || 'dh-size' => [
      ('Diffie-Hellman ${_groupBits(match)}-bit', CryptoUse.keyEstablishment),
    ],
    'dsa' => const [('DSA', CryptoUse.signature)],
    'pairing' => [_pairing(match)],
    'jose' => [_jose(match)],
    'ml-kem-level' => [('ML-KEM-$number', CryptoUse.keyEstablishment)],
    'ml-dsa-level' => [('ML-DSA-$number', CryptoUse.signature)],
    'pre-standard-pqc' => [
      name == 'kyber'
          ? ('Kyber', CryptoUse.keyEstablishment)
          : ('Dilithium', CryptoUse.signature),
    ],
    'other-pqc' => [
      (
        name.startsWith('slh')
            ? 'SLH-DSA'
            : name.startsWith('sphincs')
            ? 'SPHINCS+'
            : name.startsWith('fn')
            ? 'FN-DSA'
            : 'Falcon',
        CryptoUse.signature,
      ),
    ],
    'dependency-outside-suite' => _packageAlgorithms[match] ?? const [],
    'ml-kem-1024' => const [('ML-KEM-1024', CryptoUse.keyEstablishment)],
    'ml-dsa-87' => const [('ML-DSA-87', CryptoUse.signature)],
    'lms' => const [('LMS', CryptoUse.signature)],
    'xmss' => const [('XMSS', CryptoUse.signature)],
    _ => const [],
  };
}

/// One finding or sighting, as the inventory sees it.
final class _Signal {
  _Signal({
    required this.kind,
    required this.path,
    required this.line,
    required this.column,
    required this.match,
    this.rule,
    this.known,
    this.inCnsa2 = false,
  });

  final String kind;
  final String path;
  final int line;
  final int column;
  final String match;

  /// The rule behind a finding, or `null` for a sighting.
  final String? rule;

  /// The algorithm of a sighting that already knows it.
  final (String, CryptoUse)? known;

  /// Whether [known] is part of CNSA 2.0.
  final bool inCnsa2;

  /// The rules of the general findings that this signal speaks for.
  final Set<String> absorbed = {};

  int get end => column + match.length;

  bool overlaps(_Signal other) => column < other.end && other.column < end;
}

/// Builds the inventory of the public-key algorithms that [findings] and
/// [sightings] name.
///
/// The entries come grouped by [CryptoUse], in the order of the enum, and
/// by name inside a group. A place that a general rule and a more specific
/// one both report is counted once, under the specific name: `secp256r1`
/// is one use of P-256, reported by `elliptic-curve` and `other-curve`.
///
/// The inventory is as textual as the audit: it records names. It does not
/// know whether the code that names an algorithm runs, and it does not see
/// an algorithm that the source never names.
List<InventoryEntry> buildInventory(
  List<AuditFinding> findings, {
  List<InventorySighting> sightings = const [],
}) {
  final byLine = <(String, int), List<_Signal>>{};
  for (final finding in findings) {
    (byLine[(finding.path, finding.line)] ??= []).add(
      _Signal(
        kind: finding.rule.id,
        path: finding.path,
        line: finding.line,
        column: finding.column,
        match: finding.match,
        rule: finding.rule.id,
      ),
    );
  }
  for (final sighting in sightings) {
    (byLine[(sighting.path, sighting.line)] ??= []).add(
      _Signal(
        kind: sighting.kind,
        path: sighting.path,
        line: sighting.line,
        column: sighting.column,
        match: sighting.match,
        known: switch ((sighting.algorithm, sighting.use)) {
          (final String algorithm, final CryptoUse use) => (algorithm, use),
          _ => null,
        },
        inCnsa2: sighting.inCnsa2,
      ),
    );
  }

  final locations = <(String, CryptoUse), List<InventoryLocation>>{};
  final rules = <(String, CryptoUse), Set<String>>{};
  final inSuite = <(String, CryptoUse)>{};

  for (final signals in byLine.values) {
    final kept = <_Signal>[];
    for (final signal in signals) {
      final specific = [
        for (final other in signals)
          if ((_refines[other.kind]?.contains(signal.kind) ?? false) &&
              (_wholeLine.contains(other.kind) || other.overlaps(signal)))
            other,
      ];
      if (specific.isEmpty) {
        kept.add(signal);
      } else {
        for (final other in specific) {
          other.absorbed.add(signal.rule!);
        }
      }
    }
    for (final signal in kept) {
      final keys = switch (signal.known) {
        final known? => [known],
        null => _classify(signal.kind, signal.match),
      };
      for (final key in keys) {
        (locations[key] ??= []).add(
          InventoryLocation(
            path: signal.path,
            line: signal.line,
            column: signal.column,
            match: signal.match,
          ),
        );
        (rules[key] ??= {}).addAll([?signal.rule, ...signal.absorbed]);
        if (_suiteKinds.contains(signal.kind) || signal.inCnsa2) {
          inSuite.add(key);
        }
      }
    }
  }

  final keys = locations.keys.toList()
    ..sort((a, b) {
      final byUse = a.$2.index.compareTo(b.$2.index);
      if (byUse != 0) return byUse;
      final byName = a.$1.toLowerCase().compareTo(b.$1.toLowerCase());
      return byName != 0 ? byName : a.$1.compareTo(b.$1);
    });
  return [
    for (final key in keys)
      InventoryEntry(
        algorithm: key.$1,
        use: key.$2,
        inCnsa2: inSuite.contains(key),
        rules: rules[key]!.toList()..sort(),
        locations: locations[key]!
          ..sort((a, b) {
            final byPath = a.path.compareTo(b.path);
            if (byPath != 0) return byPath;
            final byLine = a.line.compareTo(b.line);
            return byLine != 0 ? byLine : a.column.compareTo(b.column);
          }),
      ),
  ];
}
