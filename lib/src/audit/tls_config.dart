// The tables below name the very algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'inventory.dart';

/// The kind of the sightings that come from TLS server configuration files.
const String tlsConfigKind = 'tls-config';

/// The names of the configuration files of nginx, Apache httpd, HAProxy and
/// OpenSSL.
const Set<String> _configNames = {
  'nginx.conf',
  'httpd.conf',
  'apache2.conf',
  'ssl.conf',
  'haproxy.cfg',
  'openssl.cnf',
};

/// The directories whose `.conf` files nginx and Apache httpd usually
/// include, and the directories of those servers themselves.
const Set<String> _configDirectories = {
  'nginx',
  'apache2',
  'httpd',
  'haproxy',
  'conf.d',
  'sites-available',
  'sites-enabled',
  'conf-available',
  'conf-enabled',
  'mods-available',
  'mods-enabled',
};

/// Whether the inventory reads the file at [path] as a TLS configuration
/// file: a file of [_configNames], a `.cnf` file whose name starts with
/// `openssl`, or a `.conf` file in one of [_configDirectories].
bool isTlsConfigPath(String path) {
  final parts = path.split(RegExp(r'[/\\]'));
  final name = parts.last;
  if (_configNames.contains(name)) return true;
  if (name.startsWith('openssl') && name.endsWith('.cnf')) return true;
  if (!name.endsWith('.conf')) return false;
  for (var i = 0; i < parts.length - 1; i++) {
    if (_configDirectories.contains(parts[i])) return true;
  }
  return false;
}

/// The groups of TLS key establishment and the algorithms each one uses,
/// by their names in the IANA registry "TLS Supported Groups" and in
/// OpenSSL, in lower case.
const Map<String, List<String>> _groups = {
  // RFC 8422, section 5.1.1, and the names OpenSSL accepts for them.
  'secp256r1': ['P-256'],
  'prime256v1': ['P-256'],
  'p-256': ['P-256'],
  'secp384r1': ['P-384'],
  'p-384': ['P-384'],
  'secp521r1': ['P-521'],
  'p-521': ['P-521'],
  // RFC 8446, section 4.2.7.
  'x25519': ['X25519'],
  'x448': ['X448'],
  // RFC 7919.
  'ffdhe2048': ['Diffie-Hellman 2048-bit'],
  'ffdhe3072': ['Diffie-Hellman 3072-bit'],
  'ffdhe4096': ['Diffie-Hellman 4096-bit'],
  'ffdhe6144': ['Diffie-Hellman 6144-bit'],
  'ffdhe8192': ['Diffie-Hellman 8192-bit'],
  // ML-KEM alone and the hybrids with ML-KEM, as OpenSSL 3.5 names them.
  'mlkem512': ['ML-KEM-512'],
  'mlkem768': ['ML-KEM-768'],
  'mlkem1024': ['ML-KEM-1024'],
  'x25519mlkem768': ['ML-KEM-768', 'X25519'],
  'secp256r1mlkem768': ['ML-KEM-768', 'P-256'],
  'secp384r1mlkem1024': ['ML-KEM-1024', 'P-384'],
  // The draft hybrid that browsers offered before ML-KEM was final.
  'x25519kyber768draft00': ['Kyber', 'X25519'],
};

/// The TLS signature schemes, by their names in the IANA registry "TLS
/// SignatureScheme" and in OpenSSL, in lower case. The RSA schemes are
/// recognized by their prefix.
const Map<String, String> _signatureSchemes = {
  // RFC 8446, section 4.2.3.
  'ecdsa_secp256r1_sha256': 'P-256',
  'ecdsa_secp384r1_sha384': 'P-384',
  'ecdsa_secp521r1_sha512': 'P-521',
  'ecdsa_sha1': 'ECDSA',
  'ed25519': 'Ed25519',
  'ed448': 'Ed448',
  // ML-DSA in TLS 1.3, as OpenSSL 3.5 names it.
  'mldsa44': 'ML-DSA-44',
  'mldsa65': 'ML-DSA-65',
  'mldsa87': 'ML-DSA-87',
};

/// The public-key algorithms of the `algorithm+hash` form of OpenSSL, as in
/// `ECDSA+SHA384`.
const Map<String, String> _openSslSignatureAlgorithms = {
  'rsa': 'RSA',
  'rsa-pss': 'RSA',
  'pss': 'RSA',
  'dsa': 'DSA',
  'ecdsa': 'ECDSA',
};

/// The algorithms of CNSA 2.0 that a TLS configuration can name.
const Set<String> _suiteAlgorithms = {'ML-KEM-1024', 'ML-DSA-87'};

/// The names of the OpenSSL configuration commands that take a list of
/// groups, in lower case.
const Set<String> _groupCommands = {'groups', 'curves'};

/// The names of the OpenSSL configuration commands that take a list of
/// signature schemes, in lower case.
const Set<String> _signatureCommands = {
  'signaturealgorithms',
  'clientsignaturealgorithms',
  'sigalgs',
  'clientsigalgs',
};

/// `ssl_conf_command` of nginx, also with a prefix such as `proxy_`, and
/// `SSLOpenSSLConfCmd` of Apache httpd: a command of OpenSSL and its value.
final RegExp _confCommand = RegExp(
  r'^\s*(?:[a-z_]*ssl_conf_command|sslopensslconfcmd)\s+"?([a-z]+)"?\s+(.*)$',
  caseSensitive: false,
);

/// `ssl_ecdh_curve` of nginx, also with a prefix such as `proxy_`.
final RegExp _nginxCurves = RegExp(
  r'^\s*[a-z_]*ssl_ecdh_curve\s+(.*)$',
  caseSensitive: false,
);

/// A command of an OpenSSL configuration file, as in `Groups = X25519`.
final RegExp _openSslCommand = RegExp(
  r'^\s*([a-z]+)\s*=\s*(.*)$',
  caseSensitive: false,
);

/// The global settings of HAProxy, as in `ssl-default-bind-curves`.
final RegExp _haproxyDefault = RegExp(
  r'^\s*ssl-default-(?:bind|server)-(curves|sigalgs|client-sigalgs)\s+(.*)$',
  caseSensitive: false,
);

/// The settings of a `bind`, `server` or `default-server` line of HAProxy.
final RegExp _haproxyLine = RegExp(
  r'^\s*(?:bind|server|default-server)\s',
  caseSensitive: false,
);

final RegExp _haproxyOption = RegExp(
  r'(?:^|\s)(curves|sigalgs|client-sigalgs)\s+(\S+)',
  caseSensitive: false,
);

final RegExp _name = RegExp(
  r'[^\s:,/;"'
  "'"
  r']+',
);

/// Reads the TLS configuration [text] at [path] for the inventory.
///
/// It reads the lists of groups and of signature schemes in the
/// configuration files of nginx (`ssl_ecdh_curve` and `ssl_conf_command`),
/// Apache httpd (`SSLOpenSSLConfCmd`), HAProxy (`ssl-default-bind-curves`,
/// `curves`, `sigalgs` and their siblings) and OpenSSL (`Groups`, `Curves`,
/// `SignatureAlgorithms` and their siblings). Each name it knows is reported
/// at its own column, and a hybrid group once for each of its algorithms.
/// A name that starts with `-` removes it from a list, so it is not
/// reported. Names it does not know are skipped.
///
/// The cipher suites and the defaults of each server and of OpenSSL, which
/// apply when a file lists no group, are not reported.
List<InventorySighting> scanTlsConfig(String path, String text) {
  final sightings = <InventorySighting>[];
  var lineNumber = 0;
  for (final raw in text.split('\n')) {
    lineNumber++;
    final line = _withoutComment(
      raw.endsWith('\r') ? raw.substring(0, raw.length - 1) : raw,
    );
    for (final (start, value, isGroups) in _lists(line)) {
      for (final match in _name.allMatches(value)) {
        var name = match[0]!;
        var column = start + match.start + 1;
        if (name.startsWith('-')) continue;
        while (name.startsWith('?') || name.startsWith('*')) {
          name = name.substring(1);
          column++;
        }
        final lower = name.toLowerCase();
        final algorithms = isGroups
            ? _groups[lower] ?? const <String>[]
            : [?_signatureAlgorithm(lower)];
        for (final algorithm in algorithms) {
          sightings.add(
            InventorySighting(
              kind: tlsConfigKind,
              path: path,
              line: lineNumber,
              column: column,
              match: name,
              algorithm: algorithm,
              use: isGroups ? CryptoUse.keyEstablishment : CryptoUse.signature,
              inCnsa2: _suiteAlgorithms.contains(algorithm),
            ),
          );
        }
      }
    }
  }
  return sightings;
}

/// The lists of groups or signature schemes on [line]: where each value
/// starts, the value, and whether it lists groups.
List<(int, String, bool)> _lists(String line) {
  final command = _confCommand.firstMatch(line);
  if (command != null) {
    final kind = _commandKind(command[1]!);
    if (kind == null) return const [];
    return [(line.length - command[2]!.length, command[2]!, kind)];
  }
  final curves = _nginxCurves.firstMatch(line);
  if (curves != null) {
    return [(line.length - curves[1]!.length, curves[1]!, true)];
  }
  final haproxy = _haproxyDefault.firstMatch(line);
  if (haproxy != null) {
    final isGroups = haproxy[1]!.toLowerCase() == 'curves';
    return [(line.length - haproxy[2]!.length, haproxy[2]!, isGroups)];
  }
  if (_haproxyLine.hasMatch(line)) {
    return [
      for (final option in _haproxyOption.allMatches(line))
        (
          option.end - option[2]!.length,
          option[2]!,
          option[1]!.toLowerCase() == 'curves',
        ),
    ];
  }
  final openSsl = _openSslCommand.firstMatch(line);
  if (openSsl != null) {
    final kind = _commandKind(openSsl[1]!);
    if (kind == null) return const [];
    return [(line.length - openSsl[2]!.length, openSsl[2]!, kind)];
  }
  return const [];
}

/// Whether the OpenSSL command [name] takes groups (`true`) or signature
/// schemes (`false`), or `null` for any other command.
bool? _commandKind(String name) {
  final lower = name.toLowerCase();
  if (_groupCommands.contains(lower)) return true;
  if (_signatureCommands.contains(lower)) return false;
  return null;
}

/// The algorithm of the signature scheme [name], in lower case, or `null`.
String? _signatureAlgorithm(String name) {
  final known = _signatureSchemes[name];
  if (known != null) return known;
  if (name.startsWith('rsa_pss_') || name.startsWith('rsa_pkcs1_')) {
    return 'RSA';
  }
  final plus = name.indexOf('+');
  if (plus > 0) return _openSslSignatureAlgorithms[name.substring(0, plus)];
  return null;
}

/// [line] without a comment that starts with `#` at its start or after a
/// space. A `#` inside a name is kept.
String _withoutComment(String line) {
  for (var i = 0; i < line.length; i++) {
    if (line.codeUnitAt(i) == 0x23 &&
        (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
      return line.substring(0, i);
    }
  }
  return line;
}
