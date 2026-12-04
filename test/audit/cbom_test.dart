// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';

import 'package:cnsa/src/audit/cbom.dart';
import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/pubspec.dart';
import 'package:cnsa/src/audit/scanner.dart';
import 'package:test/test.dart';

const _source = '''
final a = X25519();
final b = Ed25519(); final c = X25519();
final k = MlKem1024.generateKeyPair();
final r = RSAKeyGeneratorParameters(e, 2048, 64);
const kex = 'diffie-hellman-group14-sha256';
''';

Map<String, Object?> _bom(
  String source, {
  String pubspec = '',
  String? serialNumber,
  DateTime? timestamp,
}) =>
    jsonDecode(
          cycloneDxBom(
            buildInventory([
              ...scanSource('lib/a.dart', source),
              ...scanPubspec('pubspec.yaml', pubspec),
            ], sightings: scanForInventory('lib/a.dart', source)),
            serialNumber: serialNumber,
            timestamp: timestamp,
          ),
        )
        as Map<String, Object?>;

List<Map<String, Object?>> _components(String source, {String pubspec = ''}) =>
    (_bom(source, pubspec: pubspec)['components']! as List<Object?>)
        .cast<Map<String, Object?>>();

/// The `algorithmProperties` of the only component that [source] gives.
Map<String, Object?> _algorithm(String source) =>
    (_components(source).single['cryptoProperties']!
            as Map<String, Object?>)['algorithmProperties']!
        as Map<String, Object?>;

void main() {
  group('cycloneDxBom', () {
    test('writes the envelope of CycloneDX 1.6', () {
      final bom = _bom(_source);
      expect(bom.keys, [
        r'$schema',
        'bomFormat',
        'specVersion',
        'version',
        'metadata',
        'components',
      ]);
      expect(
        bom[r'$schema'],
        'http://cyclonedx.org/schema/bom-1.6.schema.json',
      );
      expect(bom['bomFormat'], 'CycloneDX');
      expect(bom['specVersion'], '1.6');
      expect(cycloneDxSpecVersion, '1.6');
      expect(bom['version'], 1);
      expect(bom['metadata'], {
        'tools': {
          'components': [
            {'type': 'application', 'name': 'cnsa audit'},
          ],
        },
      });
    });

    test('adds a serial number and a timestamp when given', () {
      final bom = _bom(
        _source,
        serialNumber: '3e671687-395b-41f5-a30f-a58921a69b79',
        timestamp: DateTime.utc(2026, 12, 4, 9, 30),
      );
      expect(
        bom['serialNumber'],
        'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
      );
      expect(
        (bom['metadata']! as Map<String, Object?>)['timestamp'],
        '2026-12-04T09:30:00.000Z',
      );
    });

    test('depends on the inventory alone without them', () {
      expect(
        cycloneDxBom(buildInventory(scanSource('a.dart', _source))),
        cycloneDxBom(buildInventory(scanSource('a.dart', _source))),
      );
    });

    test('writes one cryptographic asset for each algorithm', () {
      final components = _components(_source);
      expect(
        [for (final c in components) c['name']],
        [
          'Diffie-Hellman 2048-bit',
          'ML-KEM-1024',
          'X25519',
          'Ed25519',
          'RSA-2048',
        ],
      );
      for (final component in components) {
        expect(component.keys, [
          'type',
          'bom-ref',
          'name',
          'cryptoProperties',
          'evidence',
          'properties',
        ]);
        expect(component['type'], 'cryptographic-asset');
        expect(
          (component['cryptoProperties']! as Map<String, Object?>)['assetType'],
          'algorithm',
        );
      }
      final references = [for (final c in components) c['bom-ref']];
      expect(references.toSet(), hasLength(references.length));
      expect(
        references.first,
        'cnsa-audit:key-establishment:Diffie-Hellman 2048-bit',
      );
    });

    test('records every place as an occurrence', () {
      final x25519 = _components(
        _source,
      ).firstWhere((component) => component['name'] == 'X25519');
      expect(x25519['evidence'], {
        'occurrences': [
          {
            'location': 'lib/a.dart',
            'line': 1,
            'offset': 11,
            'symbol': 'X25519',
          },
          {
            'location': 'lib/a.dart',
            'line': 2,
            'offset': 32,
            'symbol': 'X25519',
          },
        ],
      });
    });

    test('keeps the use, the suite and the rules as properties', () {
      final components = _components(_source);
      expect(components[2]['properties'], [
        {'name': 'cnsa:inCnsa2', 'value': 'false'},
        {'name': 'cnsa:use', 'value': 'key-establishment'},
        {'name': 'cnsa:rule', 'value': 'curve25519'},
        {'name': 'cnsa:rule', 'value': 'other-curve'},
      ]);
      expect(components[1]['properties'], [
        {'name': 'cnsa:inCnsa2', 'value': 'true'},
        {'name': 'cnsa:use', 'value': 'key-establishment'},
      ]);
    });

    test('names the primitive, the parameter set and the category', () {
      const expected = <String, Map<String, Object?>>{
        'final a = X25519();': {
          'primitive': 'key-agree',
          'nistQuantumSecurityLevel': 0,
        },
        'final a = Ecdh.generate();': {
          'primitive': 'key-agree',
          'nistQuantumSecurityLevel': 0,
        },
        "const g = 'modp1024';": {
          'primitive': 'key-agree',
          'parameterSetIdentifier': '1024',
          'nistQuantumSecurityLevel': 0,
        },
        'final g = DiffieHellman(p);': {
          'primitive': 'key-agree',
          'nistQuantumSecurityLevel': 0,
        },
        'final k = MlKem1024();': {
          'primitive': 'kem',
          'parameterSetIdentifier': '1024',
          'nistQuantumSecurityLevel': 5,
        },
        'final k = MlKem768();': {
          'primitive': 'kem',
          'parameterSetIdentifier': '768',
          'nistQuantumSecurityLevel': 3,
        },
        'final k = MlKem512();': {
          'primitive': 'kem',
          'parameterSetIdentifier': '512',
          'nistQuantumSecurityLevel': 1,
        },
        // The draft has no category of its own in the standards.
        'final k = Kyber();': {'primitive': 'kem'},
        'final s = MlDsa87();': {
          'primitive': 'signature',
          'parameterSetIdentifier': '87',
          'nistQuantumSecurityLevel': 5,
        },
        'final s = MlDsa65();': {
          'primitive': 'signature',
          'parameterSetIdentifier': '65',
          'nistQuantumSecurityLevel': 3,
        },
        'final s = MlDsa44();': {
          'primitive': 'signature',
          'parameterSetIdentifier': '44',
          'nistQuantumSecurityLevel': 2,
        },
        // The category of these depends on parameters the name lacks.
        'final s = SlhDsa();': {'primitive': 'signature'},
        "const p = 'LMS_SHA256_M24_H10';": {'primitive': 'signature'},
        'final s = XmssVerifier();': {'primitive': 'signature'},
        'final s = Ed25519();': {
          'primitive': 'signature',
          'nistQuantumSecurityLevel': 0,
        },
        "const s = 'SHA384withDSA';": {
          'primitive': 'signature',
          'nistQuantumSecurityLevel': 0,
        },
        'final r = RSAKeyGenerator();': {
          'primitive': 'unknown',
          'nistQuantumSecurityLevel': 0,
        },
        "const r = 'RSA-4096';": {
          'primitive': 'unknown',
          'parameterSetIdentifier': '4096',
          'nistQuantumSecurityLevel': 0,
        },
        "const c = 'secp256r1';": {
          'primitive': 'unknown',
          'nistQuantumSecurityLevel': 0,
        },
        "const c = 'BLS12-381';": {
          'primitive': 'unknown',
          'nistQuantumSecurityLevel': 0,
        },
      };
      for (final MapEntry(key: source, value: properties) in expected.entries) {
        expect(_algorithm(source), properties, reason: source);
      }
    });

    test('lists the packages of pubspec.yaml as occurrences', () {
      final component = _components(
        '',
        pubspec: 'dependencies:\n  ed25519_edwards: any\n',
      ).single;
      expect(component['name'], 'Ed25519');
      expect(component['evidence'], {
        'occurrences': [
          {
            'location': 'pubspec.yaml',
            'line': 2,
            'offset': 3,
            'symbol': 'ed25519_edwards',
          },
        ],
      });
    });

    test('writes an empty list for an empty inventory', () {
      expect(_bom('final d = Sha384.hash(b);')['components'], isEmpty);
    });

    test('only uses fields of the CycloneDX 1.6 schema', () {
      // The fields that bom-1.6.schema.json defines for each object used
      // here. The objects do not allow others.
      const allowed = <String, Set<String>>{
        'bom': {
          r'$schema',
          'bomFormat',
          'specVersion',
          'serialNumber',
          'version',
          'metadata',
          'components',
        },
        'metadata': {'timestamp', 'tools'},
        'component': {
          'type',
          'bom-ref',
          'name',
          'cryptoProperties',
          'evidence',
          'properties',
        },
        'cryptoProperties': {'assetType', 'algorithmProperties'},
        'algorithmProperties': {
          'primitive',
          'parameterSetIdentifier',
          'nistQuantumSecurityLevel',
        },
        'occurrence': {'location', 'line', 'offset', 'symbol'},
        'property': {'name', 'value'},
      };
      const primitives = {'signature', 'key-agree', 'kem', 'unknown'};

      final bom = _bom(
        '$_source\nfinal s = MlDsa87(); const c = "P-384"; final d = bn254;',
        pubspec: 'dependencies:\n  pinenacl: any\n',
        serialNumber: '3e671687-395b-41f5-a30f-a58921a69b79',
        timestamp: DateTime.utc(2026),
      );
      expect(allowed['bom'], containsAll(bom.keys));
      expect(
        bom['serialNumber'],
        matches(
          r'^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-'
          r'[0-9a-f]{12}$',
        ),
      );
      expect(
        allowed['metadata'],
        containsAll((bom['metadata']! as Map<String, Object?>).keys),
      );
      for (final component
          in (bom['components']! as List<Object?>)
              .cast<Map<String, Object?>>()) {
        expect(allowed['component'], containsAll(component.keys));
        final crypto = component['cryptoProperties']! as Map<String, Object?>;
        expect(allowed['cryptoProperties'], containsAll(crypto.keys));
        final algorithm =
            crypto['algorithmProperties']! as Map<String, Object?>;
        expect(allowed['algorithmProperties'], containsAll(algorithm.keys));
        expect(primitives, contains(algorithm['primitive']));
        expect(
          algorithm['nistQuantumSecurityLevel'] ?? 0,
          inInclusiveRange(0, 6),
        );
        final evidence = component['evidence']! as Map<String, Object?>;
        expect(evidence.keys, ['occurrences']);
        for (final occurrence
            in (evidence['occurrences']! as List<Object?>)
                .cast<Map<String, Object?>>()) {
          expect(allowed['occurrence'], containsAll(occurrence.keys));
          expect(occurrence['location'], isA<String>());
          expect(occurrence['line'], isA<int>());
          expect(occurrence['offset'], isA<int>());
        }
        for (final property
            in (component['properties']! as List<Object?>)
                .cast<Map<String, Object?>>()) {
          expect(allowed['property'], containsAll(property.keys));
          expect(property['value'], isA<String>());
        }
      }
    });
  });
}
