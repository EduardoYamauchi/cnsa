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
  }) : expression = RegExp(pattern, caseSensitive: caseSensitive);

  /// Short stable identifier, shown in reports.
  final String id;

  /// How serious a match is.
  final AuditSeverity severity;

  /// What a line of code must contain to trigger the rule.
  final RegExp expression;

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
        '^(?:blake2b|dart_des|ecdsa|ed25519_edwards|elliptic|fast_rsa|kyber|'
        'md5_plugin|pinenacl|post_quantum|rc4|rsa_encrypt|secp256k1|'
        'simple_rsa|tripledes|x25519|xkyber_crypto)\$',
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
        '^(?:basic_utils|cipherlib|crypto|crypto_keys|cryptography|'
        'cryptography_flutter|cryptography_plus|dart_pg|encrypt|'
        'flutter_sodium|hashlib|liboqs|native_crypto|openpgp|oqs|'
        'pointycastle|pqcrypto|sodium|sodium_libs|steel_crypt|webcrypto)\$',
    caseSensitive: true,
    problem: 'This package provides cryptography beyond CNSA 2.0.',
    advice: 'Check that the project only uses CNSA 2.0 algorithms from it.',
  ),
]);
