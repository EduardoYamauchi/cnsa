// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

@TestOn('vm')
library;

import 'dart:io';
import 'dart:math';

import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/ssh_config.dart';
import 'package:test/test.dart';

List<String> _scan(String text) => [
  for (final sighting in scanSshConfig('sshd_config', text))
    '${sighting.line}:${sighting.column} ${sighting.algorithm} '
        '${sighting.use!.jsonName} ${sighting.match}'
        '${sighting.inCnsa2 ? ' cnsa' : ''}',
];

/// The keywords that `ssh -G` prints and that list algorithms.
const List<String> _listKeywords = [
  'kexalgorithms',
  'hostkeyalgorithms',
  'pubkeyacceptedalgorithms',
  'hostbasedacceptedalgorithms',
  'casignaturealgorithms',
];

/// Whether the local `ssh` prints its configuration.
bool _hasSsh() {
  try {
    return Process.runSync('ssh', ['-G', 'example.invalid']).exitCode == 0;
  } on ProcessException {
    return false;
  }
}

void main() {
  group('scanSshConfig', () {
    test('reads key exchanges and signature algorithms at their column', () {
      expect(
        _scan(
          '# Server settings\n'
          'Port 22\n'
          'KexAlgorithms mlkem1024nistp384-sha384,curve25519-sha256\n'
          'HostKeyAlgorithms=ssh-ed25519,rsa-sha2-512-cert-v01@openssh.com\n',
        ),
        [
          '3:15 ML-KEM-1024 key-establishment mlkem1024nistp384-sha384 cnsa',
          '3:15 P-384 key-establishment mlkem1024nistp384-sha384',
          '3:40 X25519 key-establishment curve25519-sha256',
          '4:19 Ed25519 signature ssh-ed25519',
          '4:31 RSA signature rsa-sha2-512-cert-v01@openssh.com',
        ],
      );
    });

    test('names every key exchange of RFC 4253, 8268, 5656, 8731 and '
        '10042', () {
      String first(String method) =>
          _scan('KexAlgorithms $method').map((s) => s.split(' ')[1]).join('+');
      expect(_scan('KexAlgorithms diffie-hellman-group1-sha1'), [
        '1:15 Diffie-Hellman 1024-bit key-establishment '
            'diffie-hellman-group1-sha1',
      ]);
      expect(_scan('KexAlgorithms diffie-hellman-group18-sha512'), [
        '1:15 Diffie-Hellman 8192-bit key-establishment '
            'diffie-hellman-group18-sha512',
      ]);
      expect(_scan('KexAlgorithms diffie-hellman-group-exchange-sha256'), [
        '1:15 Diffie-Hellman key-establishment '
            'diffie-hellman-group-exchange-sha256',
      ]);
      expect(first('ecdh-sha2-nistp256'), 'P-256');
      expect(first('ecdh-sha2-nistp521'), 'P-521');
      expect(first('curve448-sha512'), 'X448');
      expect(first('sntrup761x25519-sha512@openssh.com'), 'sntrup761+X25519');
      expect(first('mlkem768x25519-sha256'), 'ML-KEM-768+X25519');
      expect(first('mlkem768nistp256-sha256'), 'ML-KEM-768+P-256');
      expect(first('gss-group14-sha256-'), '');
    });

    test('follows the syntax of ssh_config(5) and sshd_config(5)', () {
      expect(
        _scan(
          '  kexalgorithms +sntrup761x25519-sha512\n'
          'KexAlgorithms -diffie-hellman-group1-sha1\n'
          'PubkeyAcceptedAlgorithms ^ssh-rsa,unknown-alg,ecdsa-sha2-*\n'
          'CASignatureAlgorithms = ecdsa-sha2-nistp384 # comment ssh-dss\n'
          'HostbasedAcceptedKeyTypes "ssh-ed25519"\n'
          '#KexAlgorithms curve25519-sha256\n'
          'HostKey /etc/ssh/ssh_host_rsa_key\n'
          'KexAlgorithms ecdh-sha2-nistp521\r\n'
          'KexAlgorithms\n',
        ),
        [
          '1:18 sntrup761 key-establishment sntrup761x25519-sha512',
          '1:18 X25519 key-establishment sntrup761x25519-sha512',
          '3:27 RSA signature ssh-rsa',
          '4:25 P-384 signature ecdsa-sha2-nistp384',
          '5:28 Ed25519 signature ssh-ed25519',
          '8:15 P-521 key-establishment ecdh-sha2-nistp521',
        ],
      );
    });

    test('reads security keys and certificates of every key type', () {
      expect(
        _scan(
          'PubkeyAcceptedAlgorithms '
          'webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,'
          'sk-ssh-ed25519-cert-v01@openssh.com,ssh-dss,ssh-ed448',
        ),
        [
          '1:26 P-256 signature '
              'webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com',
          '1:79 Ed25519 signature sk-ssh-ed25519-cert-v01@openssh.com',
          '1:115 DSA signature ssh-dss',
          '1:123 Ed448 signature ssh-ed448',
        ],
      );
    });

    test('never throws on damaged lines', () {
      final random = Random(1206);
      const pieces = [
        'KexAlgorithms',
        'hostkeyalgorithms',
        '=',
        ' ',
        ',',
        '+',
        '-',
        '^',
        '#',
        '"',
        '\r',
        '\t',
        'mlkem1024nistp384-sha384',
        'ssh-rsa',
        '*',
        '-cert-v01@openssh.com',
        'é',
        '',
      ];
      for (var i = 0; i < 2000; i++) {
        final text = [
          for (var j = random.nextInt(12); j > 0; j--)
            pieces[random.nextInt(pieces.length)],
        ].join(random.nextBool() ? '' : '\n');
        for (final sighting in scanSshConfig('fuzz', text)) {
          expect(sighting.column, greaterThan(0));
          expect(sighting.algorithm, isNotEmpty);
        }
      }
    });

    test(
      'knows every name that the local OpenSSH lists',
      () {
        final result = Process.runSync('ssh', ['-G', 'example.invalid']);
        final text = result.stdout as String;
        final listed = <String>{};
        for (final line in text.split('\n')) {
          final parts = line.split(' ');
          if (parts.length == 2 && _listKeywords.contains(parts[0])) {
            listed.addAll(parts[1].split(','));
          }
        }
        expect(listed, isNotEmpty);
        final read = {
          for (final sighting in scanSshConfig('config', text)) sighting.match,
        };
        expect(listed.difference(read), isEmpty);
      },
      skip: _hasSsh() ? null : 'needs the ssh command line tool',
    );
  });

  group('isSshConfigPath', () {
    test('takes the two files and the files they include', () {
      for (final path in [
        'sshd_config',
        'etc/ssh/sshd_config',
        'deploy/ssh_config',
        'etc/ssh/sshd_config.d/50-hardening.conf',
        r'C:\ProgramData\ssh\sshd_config',
        'ssh_config.d/hosts.conf',
      ]) {
        expect(isSshConfigPath(path), isTrue, reason: path);
      }
      for (final path in [
        'sshd_config.bak',
        'sshd_config.d',
        'nginx/50-hardening.conf',
        'sshd_config.d/notes.txt',
        'config',
        'ssh_config.dart',
      ]) {
        expect(isSshConfigPath(path), isFalse, reason: path);
      }
    });
  });

  test('its sightings have their own kind', () {
    final sighting = scanSshConfig('a', 'KexAlgorithms curve25519-sha256');
    expect(sighting.single.kind, sshConfigKind);
    expect(sshConfigKind, isNot(keyFileKind));
  });
}
