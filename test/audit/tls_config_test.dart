// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/tls_config.dart';
import 'package:test/test.dart';

List<String> _scan(String text) => [
  for (final sighting in scanTlsConfig('nginx.conf', text))
    '${sighting.line}:${sighting.column} ${sighting.algorithm} '
        '${sighting.use!.jsonName} ${sighting.match}'
        '${sighting.inCnsa2 ? ' cnsa' : ''}',
];

/// The algorithms a one-line list of groups gives, joined with `+`.
String _groups(String list) => [
  for (final sighting in scanTlsConfig('nginx.conf', 'ssl_ecdh_curve $list;'))
    sighting.algorithm,
].join('+');

/// The algorithms a one-line list of signature schemes gives.
String _signatures(String list) => [
  for (final sighting in scanTlsConfig(
    'nginx.conf',
    'ssl_conf_command SignatureAlgorithms $list;',
  ))
    sighting.algorithm,
].join('+');

void main() {
  group('scanTlsConfig', () {
    test('reads nginx groups and signature schemes at their column', () {
      expect(
        _scan(
          '# TLS settings\n'
          'server {\n'
          '    ssl_protocols TLSv1.3;\n'
          '    ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;\n'
          '    ssl_conf_command SignatureAlgorithms '
          'mldsa87:ecdsa_secp384r1_sha384;\n'
          '}\n',
        ),
        [
          '4:20 ML-KEM-1024 key-establishment SecP384r1MLKEM1024 cnsa',
          '4:20 P-384 key-establishment SecP384r1MLKEM1024',
          '4:39 ML-KEM-768 key-establishment X25519MLKEM768',
          '4:39 X25519 key-establishment X25519MLKEM768',
          '4:54 P-384 key-establishment secp384r1',
          '5:42 ML-DSA-87 signature mldsa87 cnsa',
          '5:50 P-384 signature ecdsa_secp384r1_sha384',
        ],
      );
    });

    test('reads ssl_conf_command Groups and Curves, quoted or not, and '
        'the upstream variants', () {
      expect(_scan('ssl_conf_command Groups "X25519MLKEM768:X25519";'), [
        '1:26 ML-KEM-768 key-establishment X25519MLKEM768',
        '1:26 X25519 key-establishment X25519MLKEM768',
        '1:41 X25519 key-establishment X25519',
      ]);
      expect(_scan('proxy_ssl_conf_command Curves prime256v1;'), [
        '1:31 P-256 key-establishment prime256v1',
      ]);
      expect(
        _scan('ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;'),
        isEmpty,
      );
    });

    test('reads SSLOpenSSLConfCmd of Apache httpd', () {
      expect(
        _scan(
          '<VirtualHost *:443>\n'
          '  SSLOpenSSLConfCmd Curves X25519:secp521r1\n'
          '  SSLOpenSSLConfCmd SignatureAlgorithms '
          'rsa_pss_rsae_sha256:ed25519\n'
          '</VirtualHost>\n',
        ),
        [
          '2:28 X25519 key-establishment X25519',
          '2:35 P-521 key-establishment secp521r1',
          '3:41 RSA signature rsa_pss_rsae_sha256',
          '3:61 Ed25519 signature ed25519',
        ],
      );
    });

    test('reads an OpenSSL configuration file', () {
      expect(
        _scan(
          '[system_default_sect]\n'
          'MinProtocol = TLSv1.2\n'
          'Groups = ?SecP384r1MLKEM1024:*X25519/ffdhe3072\n'
          'SignatureAlgorithms = ECDSA+SHA384:RSA-PSS+SHA256\n',
        ),
        [
          '3:11 ML-KEM-1024 key-establishment SecP384r1MLKEM1024 cnsa',
          '3:11 P-384 key-establishment SecP384r1MLKEM1024',
          '3:31 X25519 key-establishment X25519',
          '3:38 Diffie-Hellman 3072-bit key-establishment ffdhe3072',
          '4:23 ECDSA signature ECDSA+SHA384',
          '4:36 RSA signature RSA-PSS+SHA256',
        ],
      );
    });

    test('reads the settings of HAProxy', () {
      expect(
        _scan(
          'global\n'
          '  ssl-default-bind-curves X25519MLKEM768:X25519\n'
          '  ssl-default-server-sigalgs ecdsa_secp256r1_sha256\n'
          'frontend web\n'
          '  bind :443 ssl crt /etc/site.pem curves secp384r1 '
          'sigalgs mldsa65\n',
        ),
        [
          '2:27 ML-KEM-768 key-establishment X25519MLKEM768',
          '2:27 X25519 key-establishment X25519MLKEM768',
          '2:42 X25519 key-establishment X25519',
          '3:30 P-256 signature ecdsa_secp256r1_sha256',
          '5:42 P-384 key-establishment secp384r1',
          '5:60 ML-DSA-65 signature mldsa65',
        ],
      );
    });

    test('names every group it knows', () {
      expect(_groups('secp256r1'), 'P-256');
      expect(_groups('P-256'), 'P-256');
      expect(_groups('P-384'), 'P-384');
      expect(_groups('P-521'), 'P-521');
      expect(_groups('x448'), 'X448');
      expect(_groups('ffdhe2048'), 'Diffie-Hellman 2048-bit');
      expect(_groups('ffdhe4096'), 'Diffie-Hellman 4096-bit');
      expect(_groups('ffdhe6144'), 'Diffie-Hellman 6144-bit');
      expect(_groups('ffdhe8192'), 'Diffie-Hellman 8192-bit');
      expect(_groups('MLKEM512'), 'ML-KEM-512');
      expect(_groups('MLKEM768'), 'ML-KEM-768');
      expect(_groups('MLKEM1024'), 'ML-KEM-1024');
      expect(_groups('SecP256r1MLKEM768'), 'ML-KEM-768+P-256');
      expect(_groups('X25519Kyber768Draft00'), 'Kyber+X25519');
    });

    test('names every signature scheme it knows', () {
      expect(_signatures('ecdsa_secp521r1_sha512'), 'P-521');
      expect(_signatures('ecdsa_sha1'), 'ECDSA');
      expect(_signatures('ed448'), 'Ed448');
      expect(_signatures('mldsa44'), 'ML-DSA-44');
      expect(_signatures('rsa_pkcs1_sha256'), 'RSA');
      expect(_signatures('RSA+SHA256'), 'RSA');
      expect(_signatures('PSS+SHA256'), 'RSA');
      expect(_signatures('DSA+SHA256'), 'DSA');
      expect(_scan('ssl_conf_command ClientSignatureAlgorithms mldsa87;'), [
        '1:44 ML-DSA-87 signature mldsa87 cnsa',
      ]);
      expect(_scan('SigAlgs = ed25519'), ['1:11 Ed25519 signature ed25519']);
      expect(_scan('ClientSigAlgs = ed25519'), [
        '1:17 Ed25519 signature ed25519',
      ]);
    });

    test('skips removed names, unknown names, defaults and comments', () {
      expect(_groups('auto'), '');
      expect(_groups('DEFAULT:-X25519:brainpoolP256r1'), '');
      expect(_scan('# ssl_ecdh_curve X25519;'), isEmpty);
      expect(_scan('ssl_ecdh_curve secp384r1; # X25519 later'), [
        '1:16 P-384 key-establishment secp384r1',
      ]);
      expect(_scan('ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;'), isEmpty);
      expect(_scan('MinProtocol = TLSv1.3'), isEmpty);
      expect(_scan('listen 443 ssl curves x25519;'), isEmpty);
    });

    test('reads lines that end in a carriage return', () {
      expect(_scan('ssl_ecdh_curve X25519;\r\nssl_ecdh_curve x448;\r\n'), [
        '1:16 X25519 key-establishment X25519',
        '2:16 X448 key-establishment x448',
      ]);
    });

    test('records the kind, the path and the match', () {
      final sighting = scanTlsConfig(
        'etc/nginx/nginx.conf',
        'ssl_ecdh_curve X25519;',
      ).single;
      expect(sighting.kind, tlsConfigKind);
      expect(sighting.path, 'etc/nginx/nginx.conf');
      expect(sighting.use, CryptoUse.keyEstablishment);
      expect(sighting.inCnsa2, isFalse);
    });
  });

  group('isTlsConfigPath', () {
    test('accepts the configuration files of the four programs', () {
      for (final path in [
        'nginx.conf',
        'etc/nginx/nginx.conf',
        'etc/nginx/conf.d/site.conf',
        'etc/nginx/sites-enabled/default.conf',
        'etc/apache2/apache2.conf',
        'etc/apache2/mods-enabled/ssl.conf',
        'etc/httpd/conf/httpd.conf',
        'etc/httpd/conf.d/ssl.conf',
        r'C:\nginx\conf\nginx.conf',
        'etc/haproxy/haproxy.cfg',
        'etc/ssl/openssl.cnf',
        'deploy/openssl-pq.cnf',
      ]) {
        expect(isTlsConfigPath(path), isTrue, reason: path);
      }
    });

    test('rejects other files', () {
      for (final path in [
        'app.conf',
        'etc/sshd_config.d/10.conf',
        'nginx.conf.bak',
        'lib/nginx.dart',
        'etc/nginx/mime.types',
        'tls.cnf',
      ]) {
        expect(isTlsConfigPath(path), isFalse, reason: path);
      }
    });
  });
}
