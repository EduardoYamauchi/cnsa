// The tables below name the very algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';

import 'inventory.dart';

/// The version of the CycloneDX specification that [cycloneDxBom] writes.
///
/// 1.6 is the first version with cryptographic assets. Its JSON schema is
/// https://cyclonedx.org/schema/bom-1.6.schema.json.
const String cycloneDxSpecVersion = '1.6';

/// The name of the tool in the `metadata` of the bill of materials.
const String cycloneDxToolName = 'cnsa audit';

final RegExp _digits = RegExp('[0-9]+');

/// The post-quantum algorithms the inventory can name, by the start of
/// their names. Every other name is a classical algorithm.
const List<String> _postQuantum = [
  'ML-KEM',
  'ML-DSA',
  'Kyber',
  'Dilithium',
  'SLH-DSA',
  'SPHINCS+',
  'Falcon',
  'FN-DSA',
  'LMS',
  'XMSS',
];

/// The security categories that FIPS 203 and FIPS 204 give to their
/// parameter sets.
const Map<String, int> _securityCategory = {
  'ML-KEM-512': 1,
  'ML-KEM-768': 3,
  'ML-KEM-1024': 5,
  'ML-DSA-44': 2,
  'ML-DSA-65': 3,
  'ML-DSA-87': 5,
};

/// The CycloneDX primitive of [entry].
String _primitive(InventoryEntry entry) => switch (entry.use) {
  CryptoUse.signature => 'signature',
  CryptoUse.keyEstablishment =>
    entry.algorithm.startsWith('ML-KEM') || entry.algorithm == 'Kyber'
        ? 'kem'
        : 'key-agree',
  CryptoUse.unspecified => 'unknown',
};

/// The key size or parameter set in the name of [algorithm], as in
/// `RSA-2048`, `Diffie-Hellman 2048-bit` and `ML-KEM-1024`, or `null`.
String? _parameterSet(String algorithm) {
  const sized = ['RSA-', 'Diffie-Hellman ', 'ML-'];
  if (!sized.any(algorithm.startsWith)) return null;
  return _digits.firstMatch(algorithm.substring(3))![0];
}

/// The NIST security category of [algorithm] against a quantum computer:
/// 0 for a classical algorithm, the category of the standard for ML-KEM
/// and ML-DSA, and `null` where it depends on parameters the name does not
/// show.
int? _quantumCategory(String algorithm) =>
    _postQuantum.any(algorithm.startsWith) ? _securityCategory[algorithm] : 0;

/// Renders [inventory] as a CycloneDX bill of materials in JSON, with one
/// component of type `cryptographic-asset` for each algorithm: a
/// cryptography bill of materials, or CBOM.
///
/// Each component has the algorithm as its name, the primitive, the key
/// size or parameter set when the name shows one, the places in
/// `evidence.occurrences`, and three kinds of property: `cnsa:inCnsa2`,
/// `cnsa:use` and one `cnsa:rule` for each audit rule that reported it.
/// In an occurrence, `offset` is the column and `symbol` is the text that
/// named the algorithm.
///
/// [serialNumber] is a UUID such as `3e671687-395b-41f5-a30f-a58921a69b79`
/// and [timestamp] the time of the audit. Both are left out when `null`,
/// which makes the output depend on the inventory alone.
String cycloneDxBom(
  List<InventoryEntry> inventory, {
  String? serialNumber,
  DateTime? timestamp,
}) => const JsonEncoder.withIndent('  ').convert({
  r'$schema':
      'http://cyclonedx.org/schema/bom-$cycloneDxSpecVersion.schema.json',
  'bomFormat': 'CycloneDX',
  'specVersion': cycloneDxSpecVersion,
  if (serialNumber != null) 'serialNumber': 'urn:uuid:$serialNumber',
  'version': 1,
  'metadata': {
    if (timestamp != null) 'timestamp': timestamp.toUtc().toIso8601String(),
    'tools': {
      'components': [
        {'type': 'application', 'name': cycloneDxToolName},
      ],
    },
  },
  'components': [
    for (final entry in inventory)
      {
        'type': 'cryptographic-asset',
        'bom-ref': 'cnsa-audit:${entry.use.jsonName}:${entry.algorithm}',
        'name': entry.algorithm,
        'cryptoProperties': {
          'assetType': 'algorithm',
          'algorithmProperties': {
            'primitive': _primitive(entry),
            'parameterSetIdentifier': ?_parameterSet(entry.algorithm),
            'nistQuantumSecurityLevel': ?_quantumCategory(entry.algorithm),
          },
        },
        'evidence': {
          'occurrences': [
            for (final location in entry.locations)
              {
                'location': location.path,
                'line': location.line,
                'offset': location.column,
                'symbol': location.match,
              },
          ],
        },
        'properties': [
          {'name': 'cnsa:inCnsa2', 'value': '${entry.inCnsa2}'},
          {'name': 'cnsa:use', 'value': entry.use.jsonName},
          for (final rule in entry.rules) {'name': 'cnsa:rule', 'value': rule},
        ],
      },
  ],
});
