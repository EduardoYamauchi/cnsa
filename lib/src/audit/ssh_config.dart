// The tables below name the very algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'inventory.dart';
import 'ssh_keys.dart';

/// The kind of the sightings that come from OpenSSH configuration files.
const String sshConfigKind = 'ssh-config';

/// The names of the OpenSSH configuration files, of the server and of the
/// client.
const Set<String> _configNames = {'sshd_config', 'ssh_config'};

/// The directories whose `.conf` files `Include` lines usually pull into
/// those two files.
const Set<String> _includeDirectories = {'sshd_config.d', 'ssh_config.d'};

/// Whether the inventory reads the file at [path] as an OpenSSH
/// configuration file: `sshd_config`, `ssh_config`, or a `.conf` file in
/// `sshd_config.d` or `ssh_config.d`.
bool isSshConfigPath(String path) {
  final parts = path.split(RegExp(r'[/\\]'));
  final name = parts.last;
  if (_configNames.contains(name)) return true;
  return name.endsWith('.conf') &&
      parts.length > 1 &&
      _includeDirectories.contains(parts[parts.length - 2]);
}

/// The key exchange methods and the algorithms each one uses.
const Map<String, List<String>> _keyExchanges = {
  // RFC 4253, section 8, and RFC 8268, section 3.
  'diffie-hellman-group1-sha1': ['Diffie-Hellman 1024-bit'],
  'diffie-hellman-group14-sha1': ['Diffie-Hellman 2048-bit'],
  'diffie-hellman-group14-sha256': ['Diffie-Hellman 2048-bit'],
  'diffie-hellman-group15-sha512': ['Diffie-Hellman 3072-bit'],
  'diffie-hellman-group16-sha512': ['Diffie-Hellman 4096-bit'],
  'diffie-hellman-group17-sha512': ['Diffie-Hellman 6144-bit'],
  'diffie-hellman-group18-sha512': ['Diffie-Hellman 8192-bit'],
  // RFC 4419: the server picks the group, so its size is not in the name.
  'diffie-hellman-group-exchange-sha1': ['Diffie-Hellman'],
  'diffie-hellman-group-exchange-sha256': ['Diffie-Hellman'],
  // RFC 5656, section 4.
  'ecdh-sha2-nistp256': ['P-256'],
  'ecdh-sha2-nistp384': ['P-384'],
  'ecdh-sha2-nistp521': ['P-521'],
  // RFC 8731.
  'curve25519-sha256': ['X25519'],
  'curve25519-sha256@libssh.org': ['X25519'],
  'curve448-sha512': ['X448'],
  // The hybrid of Streamlined NTRU Prime and X25519 that OpenSSH offers.
  'sntrup761x25519-sha512': ['sntrup761', 'X25519'],
  'sntrup761x25519-sha512@openssh.com': ['sntrup761', 'X25519'],
  // RFC 10042, section 2.
  'mlkem768x25519-sha256': ['ML-KEM-768', 'X25519'],
  'mlkem768nistp256-sha256': ['ML-KEM-768', 'P-256'],
  'mlkem1024nistp384-sha384': ['ML-KEM-1024', 'P-384'],
};

/// Signature algorithm names that are not key types: RSA with SHA-2
/// (RFC 8332) and the WebAuthn signatures of security keys (OpenSSH
/// PROTOCOL.u2f). The other names are the key types of [sshKeyAlgorithm].
const Map<String, String> _signatureNames = {
  'rsa-sha2-256': 'RSA',
  'rsa-sha2-512': 'RSA',
  'webauthn-sk-ecdsa-sha2-nistp256@openssh.com': 'P-256',
};

/// The ending of the type of an OpenSSH certificate.
const String _certificateSuffix = '-cert-v01@openssh.com';

/// The keywords whose lists name key exchange methods.
const Set<String> _keyExchangeKeywords = {'kexalgorithms'};

/// The keywords whose lists name signature algorithms, with their older
/// names.
const Set<String> _signatureKeywords = {
  'hostkeyalgorithms',
  'pubkeyacceptedalgorithms',
  'pubkeyacceptedkeytypes',
  'hostbasedacceptedalgorithms',
  'hostbasedacceptedkeytypes',
  'hostbasedkeytypes',
  'casignaturealgorithms',
};

/// The algorithms of CNSA 2.0 that a configuration can name.
const Set<String> _suiteAlgorithms = {'ML-KEM-1024'};

final RegExp _keywordAndValue = RegExp(r'^\s*([A-Za-z]+)(?:\s*=\s*|\s+)(.*)$');

final RegExp _token = RegExp(r'[^\s,"]+');

/// Reads the OpenSSH configuration [text] at [path] for the inventory.
///
/// It reads the lists of `KexAlgorithms`, `HostKeyAlgorithms`,
/// `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms` and
/// `CASignatureAlgorithms`, with their older names, in every section of the
/// file. Each name it knows is reported at its own column, and a hybrid key
/// exchange once for each of its algorithms. A list that starts with `-`
/// removes names from the defaults, so it is not reported. Names with a
/// wildcard and names it does not know are skipped.
///
/// The defaults of OpenSSH, which apply to a name the file never lists,
/// are not reported: they change from one version to the next.
List<InventorySighting> scanSshConfig(String path, String text) {
  final sightings = <InventorySighting>[];
  var lineNumber = 0;
  for (final raw in text.split('\n')) {
    lineNumber++;
    final line = raw.endsWith('\r') ? raw.substring(0, raw.length - 1) : raw;
    final pair = _keywordAndValue.firstMatch(line);
    if (pair == null) continue;
    final keyword = pair[1]!.toLowerCase();
    final isKeyExchange = _keyExchangeKeywords.contains(keyword);
    if (!isKeyExchange && !_signatureKeywords.contains(keyword)) continue;

    final valueStart = line.length - pair[2]!.length;
    var first = true;
    for (final match in _token.allMatches(pair[2]!)) {
      var name = match[0]!;
      var column = valueStart + match.start + 1;
      if (name.startsWith('#')) break;
      if (first) {
        first = false;
        if (name.startsWith('-')) break;
        if (name.startsWith('+') || name.startsWith('^')) {
          name = name.substring(1);
          column++;
        }
      }
      if (name.contains('*') || name.contains('?')) continue;
      final algorithms = isKeyExchange
          ? _keyExchanges[name] ?? const <String>[]
          : [?_signatureAlgorithm(name)];
      for (final algorithm in algorithms) {
        sightings.add(
          InventorySighting(
            kind: sshConfigKind,
            path: path,
            line: lineNumber,
            column: column,
            match: name,
            algorithm: algorithm,
            use: isKeyExchange
                ? CryptoUse.keyEstablishment
                : CryptoUse.signature,
            inCnsa2: _suiteAlgorithms.contains(algorithm),
          ),
        );
      }
    }
  }
  return sightings;
}

/// The algorithm of the signature algorithm or key type [name], or `null`.
/// A certificate type names the algorithm of its key.
String? _signatureAlgorithm(String name) {
  final known = _signatureNames[name] ?? sshKeyAlgorithm(name);
  if (known != null || !name.endsWith(_certificateSuffix)) return known;
  final base = name.substring(0, name.length - _certificateSuffix.length);
  return _signatureNames[base] ?? _signatureNames['$base@openssh.com'];
}
