// The rule patterns below name the very algorithms they look for.
// cnsa-audit: ignore-file

/// How serious a finding is.
enum AuditSeverity {
  /// The algorithm is broken or deprecated and should not be used anywhere.
  error,

  /// The algorithm may be sound, but it is not part of CNSA 2.0.
  warning,

  /// Something to review that is not a problem by itself. A note never makes
  /// the audit fail.
  note,
}

/// One thing the audit looks for in source code.
final class AuditRule {
  /// Creates a rule that reports every match of [pattern].
  AuditRule({
    required this.id,
    required this.severity,
    required String pattern,
    required this.problem,
    required this.advice,
    bool caseSensitive = false,
    String? gate,
  }) : expression = RegExp(pattern, caseSensitive: caseSensitive),
       gate = gate == null ? null : RegExp(gate, caseSensitive: false);

  /// Short stable identifier, shown in reports.
  final String id;

  /// How serious a match is.
  final AuditSeverity severity;

  /// What a line of code must contain to trigger the rule.
  final RegExp expression;

  /// A cheap test that every line with a match of [expression] passes, or
  /// `null`. It ignores case. The scanner applies [expression] only to the
  /// lines that pass, which keeps a long pattern from slowing the audit
  /// down. It never changes what the rule reports.
  final RegExp? gate;

  /// One sentence saying what is wrong.
  final String problem;

  /// One sentence saying what CNSA 2.0 uses for the same job.
  final String advice;
}

const String _useHash = 'Use SHA-384 or SHA-512.';
const String _useAes = 'Use AES-256.';
const String _useKem = 'Use ML-KEM-1024 for key establishment.';
const String _useSignature = 'Use ML-DSA-87 for signatures.';
const String _useKemOrSignature =
    'Use ML-KEM-1024 for key establishment and ML-DSA-87 for signatures.';

/// Start of a word or of an identifier.
const String _start = r'(?<![A-Za-z0-9])';

/// A capitalized word inside a camelCase identifier, as in `parseRsaKey`.
const String _hump = r'(?<![A-Z])';

const String _useOther =
    'Record it in the inventory and plan the move to ML-KEM-1024 and '
    'ML-DSA-87.';

/// The name RSA at the start of a word or as a hump, as the `rsa` rule reads
/// it, and also in capitals after a lowercase letter, as in
/// `generateRSAKeyPair`. There is no check of what follows.
const String _rsaWord = '(?:$_start(?:RSA|rsa)|${_hump}Rsa|(?<=[a-z])RSA)';

/// Words that say a number on the line is the size of a key.
const String _sizeHint =
    '[Gg]enerat|GENERAT|[Bb]its|BITS|[Mm]odulus|MODULUS|[Ss]ize|SIZE|'
    '[Ll]ength|LENGTH|[Ss]trength|STRENGTH';

/// The prefixes that make `DSA` part of another algorithm, as in ML-DSA.
const String _dsaFamily = 'ML|SLH|FN|EC|ED|Ml|Slh|Fn|Ec|Ed|ml|slh|fn|ec|ed';

/// The end of a word in capitals: what follows is not a lowercase letter,
/// and a capital only when it starts the next word, as in `DSAPublicKey`.
const String _endOfCapitals = '(?![a-z])(?![A-Z](?![a-z]))';

/// Not right after the name of another algorithm of the DSA family and a
/// separator, as in `ML-DSA` or `slh_dsa`.
const String _notInDsaFamily = '(?<!(?:$_dsaFamily)[-_ ])';

/// Returns a pattern that matches an RSA key size out of [sizes], which is a
/// list of numbers separated by `|`.
///
/// It reads two forms. The first is a size joined to the name, as in
/// `RSA-2048` or `rsa2048`. The second is a number that stands alone on a
/// line that also names RSA and has a word such as `generate`, `bits` or
/// `modulus`, as in `RSAKeyGeneratorParameters(e, 2048, 64)`. The second
/// form is a guess about what the number means, kept narrow on purpose.
String rsaKeySizePattern(String sizes) =>
    '$_rsaWord[-_ ]?(?:$sizes)(?![0-9])|'
    '(?<![A-Za-z0-9_.\$])(?:$sizes)(?![A-Za-z0-9_]|\\.[0-9])'
    '(?:(?<=$_rsaWord(?![a-z]).*)|(?=.*$_rsaWord(?![a-z])))'
    '(?:(?<=(?:$_sizeHint).*)|(?=.*(?:$_sizeHint)))';

/// The rules that make up the CNSA 2.0 audit.
///
/// CNSA 2.0 lists AES-256, SHA-384, SHA-512, ML-KEM-1024, ML-DSA-87, LMS and
/// XMSS. Every rule reports something outside that list. SHA-3 is not
/// reported, because ML-KEM and ML-DSA use it internally.
final List<AuditRule> cnsaAuditRules = List.unmodifiable([
  // Broken or deprecated.
  AuditRule(
    id: 'md5',
    severity: AuditSeverity.error,
    pattern: r'md5',
    problem: 'MD5 is broken.',
    advice: _useHash,
  ),
  AuditRule(
    id: 'sha1',
    severity: AuditSeverity.error,
    pattern: r'sha[-_]?1(?![0-9])',
    problem: 'SHA-1 is broken.',
    advice: _useHash,
  ),
  AuditRule(
    id: 'des',
    severity: AuditSeverity.error,
    pattern:
        '${_start}3DES|TripleDES|TripleDes|tripleDes|DESedeEngine|DESEngine|'
        '${_start}DES-(?:CBC|ECB|EDE)|["\']DES(?:ede)?[/"\']',
    caseSensitive: true,
    problem: 'DES and Triple DES are deprecated.',
    advice: _useAes,
  ),
  AuditRule(
    id: 'rc4',
    severity: AuditSeverity.error,
    pattern: '(?:$_start(?:A?RC4|a?rc4)|${_hump}Rc4)(?![a-z0-9])',
    caseSensitive: true,
    problem: 'RC4 is broken.',
    advice: _useAes,
  ),

  // Sound elsewhere, but below the strength CNSA 2.0 asks for.
  AuditRule(
    id: 'sha2-short',
    severity: AuditSeverity.warning,
    // The LMS parameter sets of SP 800-208 are named after SHA-256, as in
    // LMS_SHA256_M24_H10. LMS is part of CNSA 2.0, so those are not reported.
    pattern:
        r'(?<!lms_?)(?<!lmots_?)(?<!lm_)sha[-_]?(?:224|256)(?![0-9])|'
        r'sha[-_]?512[-_/]?(?:224|256)',
    problem:
        'SHA-224, SHA-256 and the truncated SHA-512 variants are not '
        'part of CNSA 2.0.',
    advice: _useHash,
  ),
  AuditRule(
    id: 'aes-short-key',
    severity: AuditSeverity.warning,
    pattern: r'aes[-_]?(?:128|192)(?![0-9])|with(?:128|192)bits',
    problem: 'AES with a 128-bit or 192-bit key is not part of CNSA 2.0.',
    advice: _useAes,
  ),
  AuditRule(
    id: 'other-cipher',
    severity: AuditSeverity.warning,
    pattern: r'chacha|salsa20|poly1305|blowfish|twofish|camellia',
    problem: 'This cipher is not part of CNSA 2.0.',
    advice: _useAes,
  ),

  // Vulnerable to a quantum computer.
  AuditRule(
    id: 'rsa',
    severity: AuditSeverity.warning,
    pattern: '(?:$_start(?:RSA|rsa)|${_hump}Rsa)(?![a-z])',
    caseSensitive: true,
    problem: 'RSA is not quantum-resistant and is not part of CNSA 2.0.',
    advice: _useKemOrSignature,
  ),
  AuditRule(
    id: 'ecdsa',
    severity: AuditSeverity.warning,
    pattern: r'ecdsa',
    problem: 'ECDSA is not quantum-resistant and is not part of CNSA 2.0.',
    advice: _useSignature,
  ),
  AuditRule(
    id: 'ecdh',
    severity: AuditSeverity.warning,
    pattern: r'ecdh',
    problem: 'ECDH is not quantum-resistant and is not part of CNSA 2.0.',
    advice: _useKem,
  ),
  AuditRule(
    id: 'curve25519',
    severity: AuditSeverity.warning,
    pattern: r'ed25519|x25519|curve25519|ed448|x448',
    problem:
        'Curve25519 and Curve448 algorithms are not quantum-resistant '
        'and are not part of CNSA 2.0.',
    advice: _useKemOrSignature,
  ),
  AuditRule(
    id: 'elliptic-curve',
    severity: AuditSeverity.warning,
    pattern:
        'secp(?:256|384|521)[rk]1|prime256v1|brainpool|nistp(?:256|384|521)|'
        '$_start[Pp]-?(?:256|384|521)(?![A-Za-z0-9])',
    caseSensitive: true,
    problem:
        'Elliptic curve cryptography is not quantum-resistant and is '
        'not part of CNSA 2.0.',
    advice: _useKemOrSignature,
  ),
  AuditRule(
    id: 'diffie-hellman',
    severity: AuditSeverity.warning,
    pattern: r'diffie[-_ ]?hellman|ffdhe[0-9]',
    problem:
        'Finite field Diffie-Hellman is not quantum-resistant and is '
        'not part of CNSA 2.0.',
    advice: _useKem,
  ),

  // Post-quantum, but not the parameter set or algorithm CNSA 2.0 picked.
  AuditRule(
    id: 'ml-kem-level',
    severity: AuditSeverity.warning,
    pattern: r'ml[-_ ]?kem[-_ ]?(?:512|768)',
    problem: 'ML-KEM-512 and ML-KEM-768 are not part of CNSA 2.0.',
    advice: 'Use ML-KEM-1024.',
  ),
  AuditRule(
    id: 'ml-dsa-level',
    severity: AuditSeverity.warning,
    pattern: r'ml[-_ ]?dsa[-_ ]?(?:44|65)(?![0-9])',
    problem: 'ML-DSA-44 and ML-DSA-65 are not part of CNSA 2.0.',
    advice: 'Use ML-DSA-87.',
  ),
  AuditRule(
    id: 'pre-standard-pqc',
    severity: AuditSeverity.warning,
    pattern: r'kyber|dilithium',
    problem:
        'Kyber and Dilithium are the drafts that became ML-KEM and '
        'ML-DSA. The drafts are not interoperable with the standards.',
    advice: 'Use ML-KEM-1024 and ML-DSA-87.',
  ),
  AuditRule(
    id: 'other-pqc',
    severity: AuditSeverity.warning,
    pattern: r'slh[-_ ]?dsa|sphincs|falcon[-_ ]?(?:512|1024|padded)|fn[-_]dsa',
    problem: 'SLH-DSA and Falcon are not part of CNSA 2.0.',
    advice: _useSignature,
  ),

  // Classical public-key algorithms that were outside CNSA 1.0 already.
  //
  // CNSA 1.0 allowed ECDH and ECDSA on P-384, and RSA and Diffie-Hellman
  // with a modulus of 3072 bits or more (RFC 9151, section 4). The rules
  // below report what falls short of that. They exist for the inventory
  // that the NSA advisory of 2 December 2026 asks for, which this package
  // knows only through quotations (see the README). Each one can match the
  // same text as an older, more general rule above: `secp256r1` is an
  // `elliptic-curve` finding and an `other-curve` finding.
  AuditRule(
    id: 'eddsa',
    severity: AuditSeverity.warning,
    // A lowercase `ed448` between hexadecimal digits is part of a number,
    // as in a checksum, and is not reported.
    pattern:
        '(?:$_start(?:EdDSA|EDDSA|eddsa|edDSA|edDsa|Eddsa)|'
        '$_hump(?:EdDSA|EdDsa|Eddsa))(?![a-z])|'
        '(?:Ed|ED)(?:25519|448)|'
        '(?<![0-9a-f])ed(?:25519|448)(?![0-9a-f]{2})',
    caseSensitive: true,
    gate: 'eddsa|ed25519|ed448',
    problem:
        'EdDSA (Ed25519, Ed448) was not part of CNSA 1.0 and is not part '
        'of CNSA 2.0.',
    advice: _useOther,
  ),
  AuditRule(
    id: 'other-curve',
    severity: AuditSeverity.warning,
    // P-384 and P-521 are left to the `elliptic-curve` rule. `0x448` and
    // `0x25519` are numbers, not curves.
    pattern:
        '[Ss][Ee][Cc][Pp](?:112|128|160|192|224|256)[RrKk][12]|'
        '[Ss][Ee][Cc][Tt](?:113|131|163|193|233|239|283|409|571)[RrKk][12]|'
        '(?:[Pp]rime|PRIME)(?:192|239|256)[Vv][123]|'
        '(?:[Bb]rainpool|BRAINPOOL)(?:[Pp][0-9]{3}[RrTt]1)?|'
        '[Ff][Rr][Pp]256[Vv]1|'
        '[Nn][Ii][Ss][Tt][PpKkBb]-?(?:163|192|224|233|256|283|409|571)'
        '(?![0-9])|'
        '$_start[Pp]-?(?:192|224|256)(?![A-Za-z0-9])|'
        '$_start[KB]-(?:163|233|283|409|571)(?![A-Za-z0-9])|'
        '(?<![0-9])[Xx](?:25519|448)|(?:[Cc]urve|CURVE)(?:25519|448)',
    caseSensitive: true,
    gate:
        'sec[pt][0-9]|prime[0-9]|brainpool|frp256|nist[pkb]|'
        'p-?(?:192|224|256)|[kb]-[0-9]|x25519|x448|curve25519|curve448',
    problem:
        'An elliptic curve other than P-384 and P-521 was not part of '
        'CNSA 1.0 and is not part of CNSA 2.0.',
    advice: _useOther,
  ),
  AuditRule(
    id: 'rsa-short-key',
    severity: AuditSeverity.warning,
    pattern: rsaKeySizePattern('512|768|1024|1536|2048'),
    caseSensitive: true,
    gate: 'rsa',
    problem:
        'An RSA key below 3072 bits was not part of CNSA 1.0 and is not '
        'part of CNSA 2.0.',
    advice: _useOther,
  ),
  AuditRule(
    id: 'dh-short-group',
    severity: AuditSeverity.warning,
    // The names of SSH (RFC 4253, RFC 9142), the group numbers of IKE
    // (RFC 2409, RFC 3526, RFC 5114), ffdhe2048 of TLS (RFC 7919) and a
    // size joined to the name, as in `modp1024` or `DH-2048`.
    pattern:
        'diffie[-_ ]?hellman[-_ ]?group[-_ ]?(?:1|14)(?![0-9])|'
        '$_start(?:modp|ffdhe)[-_ ]?(?:768|1024|1536|2048)(?![0-9])|'
        'oakley[-_ ]?group[-_ ]?(?:1|2|5|14)(?![0-9])|'
        '${_start}dh[-_ ]?group[-_ ]?(?:1|2|5|14|22|23|24)(?![0-9])|'
        '$_start(?:dhe?|diffie[-_ ]?hellman)[-_ ]?'
        '(?:512|768|1024|1536|2048)(?![0-9])',
    gate: 'dhe?[-_ ]?(?:group|[0-9])|diffie|modp|ffdhe|oakley',
    problem:
        'A Diffie-Hellman group below 3072 bits was not part of CNSA 1.0 '
        'and is not part of CNSA 2.0.',
    advice: _useOther,
  ),
  AuditRule(
    id: 'dsa',
    severity: AuditSeverity.warning,
    // DSA of FIPS 186, not the algorithms that end in the same letters:
    // ML-DSA, SLH-DSA, FN-DSA, ECDSA and EdDSA. The rule is narrow because
    // the letters have other meanings. Code that implements ML-DSA shortens
    // it to `Dsa` and `dsa`, as in `DsaPolynomial`, `dsaSeedLength` and
    // `'dsa.pem'`, so those forms are not reported, apart from the names of
    // object identifiers. `DSA` after an underscore or inside a longer word
    // in capitals is not reported either: `ERROR_DS_DSA_MUST_BE_INT_MASTER`
    // is about a directory server.
    pattern:
        '(?<![A-Za-z0-9_])${_notInDsaFamily}DSA$_endOfCapitals|'
        '(?<=[a-z])(?<![Ee]d|[Mm]l|[Ee]c|[Ss]lh|[Ff]n)DSA$_endOfCapitals|'
        '$_start$_notInDsaFamily(?:dsa[-_]with|dsaWith|dsa[-_]sha[0-9])|'
        '${_start}id-dsa(?![A-Za-z0-9])|${_start}ssh-dss(?![A-Za-z0-9])',
    caseSensitive: true,
    gate: 'dsa|ssh-dss',
    problem: 'DSA was not part of CNSA 1.0 and is not part of CNSA 2.0.',
    advice: _useSignature,
  ),
  AuditRule(
    id: 'pairing',
    severity: AuditSeverity.warning,
    // Pairing-friendly curves, BLS signatures and two constructions built
    // on pairings. The word "pairing" alone is not reported: in an
    // application it usually means pairing two devices.
    pattern:
        '[Bb][Ll][Ss](?:12|24)[-_ ]?[0-9]{3}|'
        '(?:$_start(?:[Aa]lt[-_]?)?[Bb][Nn]|${_hump}B[Nn])[-_]?'
        '(?:128|254|256|382|446|462|638)(?![0-9])|'
        '(?:$_start(?:BLS|bls)|${_hump}Bls)[-_ ]?'
        '(?:[Ss]ig|SIG|[Vv]erif|VERIF|[Aa]ggregat|AGGREGAT|[Pp]ublic|PUBLIC|'
        '[Pp]rivate|PRIVATE|[Ss]ecret|SECRET|[Kk]ey|KEY)[A-Za-z]*|'
        '$_start(?:[Aa]te|[Tt]ate|[Ww]eil|[Bb]ilinear)[-_ ]?[Pp]airing|'
        '$_start[Oo]ptimal[-_ ]?[Aa]te(?![a-z])|'
        '[Pp]airing[-_ ]?(?:[Bb]ased|[Ff]riendly)|'
        '$_start(?:KZG|kzg|Kzg)(?![a-z])|[Gg]roth16|GROTH16',
    caseSensitive: true,
    gate: 'bls|bn[-_]?[0-9]|pairing|optimal|kzg|groth16',
    problem:
        'Pairing-based cryptography is not quantum-resistant and is not '
        'part of CNSA 2.0.',
    advice: _useOther,
  ),
  AuditRule(
    id: 'jose',
    severity: AuditSeverity.warning,
    // The JWA names of RFC 7518 and RFC 8812 for signatures with RSA and
    // ECDSA, as JWT and JOSE libraries spell them. ECDH-ES is left to the
    // `ecdh` rule and EdDSA to the `eddsa` rule.
    pattern:
        '$_start(?:RS|PS|ES)(?:256|384|512)(?![A-Za-z0-9])|'
        '${_start}ES256K(?![A-Za-z0-9])',
    caseSensitive: true,
    gate: '[rpe]s(?:256|384|512)',
    problem:
        'This JOSE algorithm signs with RSA or ECDSA, which are not '
        'quantum-resistant and not part of CNSA 2.0.',
    advice: _useSignature,
  ),
]);

/// The rules applied to the package names in the `dependencies` of a
/// `pubspec.yaml`.
///
/// Every name below was checked to exist on pub.dev. A dependency is a place
/// to review: the source rules say which algorithms the project calls.
final List<AuditRule> cnsaDependencyRules = List.unmodifiable([
  AuditRule(
    id: 'dependency-outside-suite',
    severity: AuditSeverity.warning,
    pattern:
        '^(?:blake2b|bls_dart|bls_signatures_ffi|curve25519|dart_des|dh|'
        'diffie_hellman|ecdsa|ed25519|ed25519_dart|ed25519_edwards|'
        'ed25519_hd_key|elliptic|fast_rsa|kyber|md5_plugin|pinenacl|'
        'post_quantum|rc4|rsa|rsa_encrypt|rsa_util|secp256k1|secp256r1|'
        'simple_rsa|tripledes|tweetnacl|x25519|xkyber_crypto)\$',
    caseSensitive: true,
    problem:
        'This package is built around algorithms that are not part of '
        'CNSA 2.0.',
    advice: 'Replace it with the CNSA 2.0 algorithm for the same job.',
  ),
  AuditRule(
    id: 'dependency-crypto',
    severity: AuditSeverity.note,
    pattern:
        '^(?:basic_utils|cipherlib|crypto|crypto_keys|crypton|cryptography|'
        'cryptography_flutter|cryptography_plus|dart_jsonwebtoken|dart_pg|'
        'dartssh2|encrypt|flutter_sodium|hashlib|jose|liboqs|native_crypto|'
        'ninja|openpgp|oqs|pointycastle|pqcrypto|sodium|sodium_libs|'
        'steel_crypt|webcrypto)\$',
    caseSensitive: true,
    problem: 'This package provides cryptography beyond CNSA 2.0.',
    advice: 'Check that the project only uses CNSA 2.0 algorithms from it.',
  ),
]);
