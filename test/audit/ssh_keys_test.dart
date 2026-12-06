// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

// The keys of these tests are made by hand or by ssh-keygen when the tests
// run, so no key file is kept in the repository.

@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/key_files.dart';
import 'package:test/test.dart';

/// A `string` of the SSH wire format (RFC 4251, section 5).
List<int> _string(List<int> bytes) => [
  ...(ByteData(4)..setUint32(0, bytes.length)).buffer.asUint8List(),
  ...bytes,
];

/// A key blob made of [fields], the first one being its type.
Uint8List _blob(String type, List<List<int>> fields) => Uint8List.fromList([
  ..._string(ascii.encode(type)),
  for (final field in fields) ..._string(field),
]);

/// The one-line form of a key, as in a `.pub` file.
String _line(String type, Uint8List blob) =>
    '$type ${base64.encode(blob)} test@example';

final Uint8List _ed25519 = _blob('ssh-ed25519', [List.filled(32, 7)]);

/// An RSA key whose modulus has [bits] bits.
Uint8List _rsa(int bits) {
  final modulus = Uint8List((bits + 7) ~/ 8 + 1)..[1] = 0x80;
  return _blob('ssh-rsa', [
    [1, 0, 1],
    modulus,
  ]);
}

/// An OpenSSH private key (OpenSSH PROTOCOL.key) holding the public
/// [keys], with [count] in place of their number when given.
String _privateKey(List<Uint8List> keys, {int? count}) {
  final data = [
    ...ascii.encode('openssh-key-v1\x00'),
    ..._string(ascii.encode('aes256-ctr')),
    ..._string(ascii.encode('bcrypt')),
    ..._string(List.filled(24, 1)),
    ...(ByteData(4)..setUint32(0, count ?? keys.length)).buffer.asUint8List(),
    for (final key in keys) ..._string(key),
    ..._string(List.filled(64, 9)),
  ];
  return '-----BEGIN OPENSSH PRIVATE KEY-----\n'
      '${base64.encode(data)}\n'
      '-----END OPENSSH PRIVATE KEY-----\n';
}

/// The algorithm, use and match of each sighting, for short expectations.
List<String> _describe(List<InventorySighting> sightings) => [
  for (final sighting in sightings)
    '${sighting.line}:${sighting.column} ${sighting.algorithm} '
        '${sighting.use!.jsonName} ${sighting.match}'
        '${sighting.inCnsa2 ? ' cnsa' : ''}',
];

List<String> _scan(String text) =>
    _describe(scanKeyFile('keys', utf8.encode(text)));

/// Whether the local `ssh-keygen` can make an Ed25519 key.
bool _hasSshKeygen() {
  final workspace = Directory.systemTemp.createTempSync('cnsa_ssh_probe_');
  try {
    return Process.runSync('ssh-keygen', [
          '-q',
          '-t',
          'ed25519',
          '-N',
          '',
          '-f',
          '${workspace.path}/probe',
        ]).exitCode ==
        0;
  } on ProcessException {
    return false;
  } finally {
    workspace.deleteSync(recursive: true);
  }
}

void main() {
  group('OpenSSH public keys', () {
    test('reads every key type it knows', () {
      final keys = [
        _line('ssh-rsa', _rsa(3072)),
        _line(
          'ssh-dss',
          _blob('ssh-dss', [
            [1],
            [2],
            [3],
            [4],
          ]),
        ),
        _line(
          'ecdsa-sha2-nistp521',
          _blob('ecdsa-sha2-nistp521', [
            ascii.encode('nistp521'),
            List.filled(133, 4),
          ]),
        ),
        _line('ssh-ed25519', _ed25519),
        _line('ssh-ed448', _blob('ssh-ed448', [List.filled(57, 7)])),
        _line(
          'sk-ecdsa-sha2-nistp256@openssh.com',
          _blob('sk-ecdsa-sha2-nistp256@openssh.com', [
            ascii.encode('nistp256'),
            List.filled(65, 4),
            ascii.encode('ssh:'),
          ]),
        ),
        _line(
          'sk-ssh-ed25519@openssh.com',
          _blob('sk-ssh-ed25519@openssh.com', [
            List.filled(32, 7),
            ascii.encode('ssh:'),
          ]),
        ),
      ];
      expect(_scan(keys.join('\n')), [
        '1:1 RSA-3072 signature public key',
        '2:1 DSA signature public key',
        '3:1 P-521 signature public key',
        '4:1 Ed25519 signature public key',
        '5:1 Ed448 signature public key',
        '6:1 P-256 signature public key',
        '7:1 Ed25519 signature public key',
      ]);
    });

    test('finds the key after options and host names', () {
      final key = base64.encode(_ed25519);
      final text = [
        '# command="x" ssh-ed25519 $key',
        'command="echo ssh-rsa x",no-pty ssh-ed25519 $key user@host',
        '|1|c2FsdA==|aGFzaA== ssh-ed25519 $key',
        '@cert-authority *.example.com ssh-ed25519 $key',
        '',
      ].join('\r\n');
      expect(_scan(text), [
        '2:33 Ed25519 signature public key',
        '3:22 Ed25519 signature public key',
        '4:31 Ed25519 signature public key',
      ]);
    });

    test('takes a key only when the blob is of the type the line names', () {
      expect(_scan('ssh-rsa AAAA'), isEmpty);
      expect(_scan('Use ssh-rsa keys of 4096 bits.'), isEmpty);
      expect(_scan('ssh-rsa ${base64.encode(_ed25519)}'), isEmpty);
      expect(
        _scan(
          'ssh-unknown ${base64.encode(_blob('ssh-unknown', [
            [1],
          ]))}',
        ),
        isEmpty,
      );
      final cut = _rsa(2048).sublist(0, 30);
      expect(_scan('ssh-rsa ${base64.encode(cut)}'), isEmpty);
    });

    test('reads certificates by their type', () {
      final certificate = _blob('ssh-rsa-cert-v01@openssh.com', [
        List.filled(32, 1),
      ]);
      final security = _blob('sk-ssh-ed25519-cert-v01@openssh.com', [
        List.filled(32, 1),
      ]);
      expect(
        _scan(
          '${_line('ssh-rsa-cert-v01@openssh.com', certificate)}\n'
          '${_line('sk-ssh-ed25519-cert-v01@openssh.com', security)}',
        ),
        [
          '1:1 RSA signature certificate key',
          '2:1 Ed25519 signature certificate key',
        ],
      );
    });

    test('reads the blocks of RFC 4716 and skips their headers', () {
      final body = base64.encode(_rsa(2048));
      final text = [
        'Exported for the test',
        '---- BEGIN SSH2 PUBLIC KEY ----',
        'Comment: "a comment that goes \\',
        'on to the next line"',
        'x-note: AAAA',
        body.substring(0, 70),
        body.substring(70),
        '---- END SSH2 PUBLIC KEY ----',
      ].join('\n');
      expect(_scan(text), ['2:1 RSA-2048 signature public key']);
    });
  });

  group('OpenSSH private keys', () {
    test('reads the public keys in clear before the encrypted part', () {
      final text = 'Two keys\n${_privateKey([_ed25519, _rsa(2048)])}';
      expect(_scan(text), [
        '2:1 Ed25519 signature private key',
        '2:1 RSA-2048 signature private key',
      ]);
    });

    test('skips a damaged key and an unlikely number of keys', () {
      expect(_scan(_privateKey([_ed25519], count: 65)), isEmpty);
      expect(_scan(_privateKey([_ed25519], count: 2)), isEmpty);
      expect(
        _scan(
          '-----BEGIN OPENSSH PRIVATE KEY-----\n'
          '${base64.encode(ascii.encode('openssh-key-v2'))}\n'
          '-----END OPENSSH PRIVATE KEY-----',
        ),
        isEmpty,
      );
    });

    test('never throws on damaged keys', () {
      final random = Random(20261207);
      final valid = [
        ascii.encode(_privateKey([_ed25519, _rsa(2048)])),
        ascii.encode(_line('ssh-rsa', _rsa(2048))),
      ];
      for (var round = 0; round < 2000; round++) {
        final damaged = Uint8List.fromList(valid[round % 2]);
        for (var change = 0; change <= round % 4; change++) {
          final at = random.nextInt(damaged.length);
          damaged[at] = 0x2b + random.nextInt(80);
        }
        final cut = round.isEven
            ? damaged
            : damaged.sublist(0, random.nextInt(damaged.length));
        // Any result is fine. Throwing is not.
        scanKeyFile('fuzz', cut);
      }
    });
  });

  group('XMSS keys of RFC 9802', () {
    /// A SubjectPublicKeyInfo without parameters whose object identifier
    /// ends in [lastArc]: 34 for XMSS and 35 for XMSS^MT.
    Uint8List spki(int lastArc) => Uint8List.fromList([
      0x30, 0x32, // SubjectPublicKeyInfo
      0x30, 0x0a, 0x06, 0x08, // AlgorithmIdentifier, OBJECT IDENTIFIER
      0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, lastArc,
      0x03, 0x24, 0x00, ...List.filled(35, 5), // BIT STRING
    ]);

    test('reads XMSS and XMSS^MT as XMSS, part of CNSA 2.0', () {
      expect(_describe(scanKeyFile('xmss.der', spki(34))), [
        '1:1 XMSS signature public key cnsa',
      ]);
      expect(_describe(scanKeyFile('xmssmt.der', spki(35))), [
        '1:1 XMSS signature public key cnsa',
      ]);
    });
  });

  group('isKeyFileName', () {
    test('knows the files of OpenSSH by name', () {
      for (final name in [
        'authorized_keys',
        'authorized_keys2',
        'known_hosts',
        'id_rsa',
        'id_ed25519_sk',
        'ssh_host_ecdsa_key',
      ]) {
        expect(isKeyFileName(name), isTrue, reason: name);
      }
      for (final name in [
        'known_hosts.old',
        'id_generator',
        'ssh_host_key_notes',
      ]) {
        expect(isKeyFileName(name), isFalse, reason: name);
      }
    });
  });

  group(
    'keys made by ssh-keygen',
    () {
      late Directory workspace;

      setUp(() {
        workspace = Directory.systemTemp.createTempSync('cnsa_ssh_keys_');
      });

      tearDown(() {
        workspace.deleteSync(recursive: true);
      });

      /// Runs `ssh-keygen` in the workspace and returns the scan of [output].
      List<String> sshKeygen(List<String> arguments, String output) {
        final result = Process.runSync(
          'ssh-keygen',
          arguments,
          workingDirectory: workspace.path,
        );
        expect(result.exitCode, 0, reason: '${result.stderr}');
        final file = File('${workspace.path}/$output');
        return _describe(scanKeyFile(output, file.readAsBytesSync()));
      }

      test('reads Ed25519, ECDSA and RSA keys, encrypted or not', () {
        expect(sshKeygen(['-q', '-t', 'ed25519', '-N', '', '-f', 'ed'], 'ed'), [
          '1:1 Ed25519 signature private key',
        ]);
        expect(sshKeygen(['-l', '-f', 'ed.pub'], 'ed.pub'), [
          '1:1 Ed25519 signature public key',
        ]);
        expect(
          sshKeygen([
            '-q',
            '-t',
            'ecdsa',
            '-b',
            '384',
            '-N',
            '',
            '-f',
            'ec',
          ], 'ec'),
          ['1:1 P-384 signature private key'],
        );
        expect(
          sshKeygen([
            '-q',
            '-t',
            'rsa',
            '-b',
            '2048',
            '-N',
            'not-a-secret',
            '-f',
            'rsa',
          ], 'rsa'),
          ['1:1 RSA-2048 signature private key'],
        );
        expect(sshKeygen(['-l', '-f', 'rsa.pub'], 'rsa.pub'), [
          '1:1 RSA-2048 signature public key',
        ]);
      });

      test('reads a certificate and the export of RFC 4716', () {
        sshKeygen(['-q', '-t', 'ed25519', '-N', '', '-f', 'ca'], 'ca');
        sshKeygen([
          '-q',
          '-t',
          'rsa',
          '-b',
          '3072',
          '-N',
          '',
          '-f',
          'user',
        ], 'user');
        expect(
          sshKeygen([
            '-q',
            '-s',
            'ca',
            '-I',
            'test',
            '-n',
            'user',
            'user.pub',
          ], 'user-cert.pub'),
          ['1:1 RSA signature certificate key'],
        );
        final exported = Process.runSync('ssh-keygen', [
          '-e',
          '-f',
          'user.pub',
        ], workingDirectory: workspace.path);
        expect(exported.exitCode, 0, reason: '${exported.stderr}');
        expect(_scan(exported.stdout as String), [
          '1:1 RSA-3072 signature public key',
        ]);
      });
    },
    skip: _hasSshKeygen() ? null : 'needs the ssh-keygen command line tool',
  );
}
