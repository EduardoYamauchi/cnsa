// The tables below name the very algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';
import 'dart:typed_data';

import 'inventory.dart';

/// One key found in an OpenSSH file: where it is, its algorithm, and what
/// was read (`public key`, `private key` or `certificate key`).
typedef SshKey = ({
  int line,
  int column,
  String algorithm,
  CryptoUse use,
  String match,
});

/// The OpenSSH public key types and the algorithm each one names. SSH uses
/// host and user keys to sign, so every one is a signature key. An RSA key
/// gets its size from the key itself.
const Map<String, String> _keyTypes = {
  // RFC 4253, section 6.6.
  'ssh-rsa': 'RSA',
  'ssh-dss': 'DSA',
  // RFC 5656, section 6.2.
  'ecdsa-sha2-nistp256': 'P-256',
  'ecdsa-sha2-nistp384': 'P-384',
  'ecdsa-sha2-nistp521': 'P-521',
  // RFC 8709, section 4.
  'ssh-ed25519': 'Ed25519',
  'ssh-ed448': 'Ed448',
  // Keys held by a security key (OpenSSH PROTOCOL.u2f).
  'sk-ecdsa-sha2-nistp256@openssh.com': 'P-256',
  'sk-ecdsa-sha2-nistp384@openssh.com': 'P-384',
  'sk-ssh-ed25519@openssh.com': 'Ed25519',
};

/// The ending OpenSSH gives the type of a certificate, as in
/// `ssh-ed25519-cert-v01@openssh.com` and
/// `sk-ssh-ed25519-cert-v01@openssh.com`.
const String _certificateSuffix = '-cert-v01@openssh.com';

/// The start of an OpenSSH private key (OpenSSH PROTOCOL.key).
final Uint8List _privateKeyMagic = latin1.encode('openssh-key-v1\x00');

/// The most keys one OpenSSH private key file is read for.
const int _maxPrivateKeys = 64;

final RegExp _token = RegExp(r'\S+');

final RegExp _rfc4716Block = RegExp(
  r'---- BEGIN SSH2 PUBLIC KEY ----([\s\S]*?)---- END SSH2 PUBLIC KEY ----',
);

/// The number of bits of the unsigned big-endian integer [bytes], leading
/// zero bytes left out.
int unsignedBitLength(Uint8List bytes) {
  var start = 0;
  while (start < bytes.length && bytes[start] == 0) {
    start++;
  }
  if (start == bytes.length) return 0;
  return (bytes.length - start - 1) * 8 + bytes[start].bitLength;
}

/// The public keys of [text] in the formats of OpenSSH: one key per line,
/// as in a `.pub` file, `authorized_keys` and `known_hosts`, and the
/// `SSH2 PUBLIC KEY` blocks of RFC 4716.
///
/// A line can carry options or host names before the key, and a comment
/// after it. A key is taken only when the type named on the line is the
/// type inside the key, so text that merely names a type is not reported.
List<SshKey> scanSshPublicKeys(String text) {
  final keys = <SshKey>[];
  final blocks = _rfc4716Block.allMatches(text).toList();
  for (final block in blocks) {
    final line = _lineAt(text, block.start);
    final described = _tryDescribe(
      () => base64.decode(_rfc4716Body(block[1]!)),
    );
    if (described != null) keys.add(_key(line, 1, described));
  }

  var offset = 0;
  var line = 0;
  for (final content in text.split('\n')) {
    line++;
    final start = offset;
    offset += content.length + 1;
    if (blocks.any((block) => start >= block.start && start < block.end)) {
      continue;
    }
    final key = _oneLineKey(content, line);
    if (key != null) keys.add(key);
  }
  return keys;
}

/// The keys of the OpenSSH private key [data], the content of an `OPENSSH
/// PRIVATE KEY` block, found at [line].
///
/// The public keys stand in clear before the encrypted part (OpenSSH
/// PROTOCOL.key), so a key protected by a passphrase is read too. Throws
/// [FormatException] if [data] is not such a key.
List<SshKey> scanSshPrivateKey(Uint8List data, int line) {
  if (data.length < _privateKeyMagic.length) {
    throw const FormatException('Not an OpenSSH private key');
  }
  for (var i = 0; i < _privateKeyMagic.length; i++) {
    if (data[i] != _privateKeyMagic[i]) {
      throw const FormatException('Not an OpenSSH private key');
    }
  }
  final reader =
      _WireReader(Uint8List.sublistView(data, _privateKeyMagic.length))
        ..string() // ciphername
        ..string() // kdfname
        ..string(); // kdfoptions
  final count = reader.uint32();
  if (count > _maxPrivateKeys) {
    throw const FormatException('Too many keys');
  }
  final keys = <SshKey>[];
  for (var i = 0; i < count; i++) {
    final described = _describe(reader.string());
    if (described != null) {
      final (algorithm, certificate) = described;
      keys.add((
        line: line,
        column: 1,
        algorithm: algorithm,
        use: CryptoUse.signature,
        match: certificate ? 'certificate key' : 'private key',
      ));
    }
  }
  return keys;
}

/// The key on the one-line [content], or `null` if it holds none.
SshKey? _oneLineKey(String content, int line) {
  final trimmed = content.trimLeft();
  if (trimmed.isEmpty || trimmed.startsWith('#')) return null;
  final tokens = _token.allMatches(content).toList();
  for (var i = 0; i + 1 < tokens.length; i++) {
    final type = tokens[i][0]!;
    if (sshKeyAlgorithm(type) == null) continue;
    final described = _tryDescribe(() => base64.decode(tokens[i + 1][0]!));
    if (described == null || described.$3 != type) continue;
    return _key(line, tokens[i].start + 1, described);
  }
  return null;
}

/// The body of the RFC 4716 block [inner] without its header lines. A
/// header line holds a colon, and one that ends with a backslash goes on
/// to the next line (RFC 4716, section 3.3).
String _rfc4716Body(String inner) {
  final body = StringBuffer();
  var continued = false;
  for (final raw in inner.split('\n')) {
    final content = raw.trim();
    if (continued || content.contains(':')) {
      continued = content.endsWith(r'\');
      continue;
    }
    body.write(content);
  }
  return body.toString();
}

SshKey _key(int line, int column, (String, bool, String) described) {
  final (algorithm, certificate, _) = described;
  return (
    line: line,
    column: column,
    algorithm: algorithm,
    use: CryptoUse.signature,
    match: certificate ? 'certificate key' : 'public key',
  );
}

/// [_describe] of the blob [decode] gives, with the type the blob names,
/// or `null` if either fails.
(String, bool, String)? _tryDescribe(Uint8List Function() decode) {
  try {
    final blob = decode();
    final type = latin1.decode(_WireReader(blob).string());
    final described = _describe(blob);
    if (described == null) return null;
    return (described.$1, described.$2, type);
  } on FormatException {
    return null;
  }
}

/// The algorithm of the key [blob] and whether it is a certificate, or
/// `null` if its type is unknown. Throws [FormatException] if the blob is
/// cut short.
(String, bool)? _describe(Uint8List blob) {
  final reader = _WireReader(blob);
  final type = latin1.decode(reader.string());
  final certificate = type.endsWith(_certificateSuffix);
  final algorithm = sshKeyAlgorithm(type);
  if (algorithm == null) return null;
  if (algorithm == 'RSA' && !certificate) {
    reader.string(); // e
    return ('RSA-${unsignedBitLength(reader.string())}', false);
  }
  // The size of an RSA key in a certificate is not read: its fields come
  // after others this reader does not parse.
  return (algorithm, certificate);
}

/// The algorithm the OpenSSH key type [type] names, or `null`.
String? sshKeyAlgorithm(String type) {
  if (!type.endsWith(_certificateSuffix)) return _keyTypes[type];
  final base = type.substring(0, type.length - _certificateSuffix.length);
  return _keyTypes[base] ?? _keyTypes['$base@openssh.com'];
}

int _lineAt(String text, int offset) =>
    '\n'.allMatches(text.substring(0, offset)).length + 1;

/// Reads the `uint32` and `string` fields of the SSH wire format (RFC 4251,
/// section 5).
final class _WireReader {
  _WireReader(this._bytes);

  final Uint8List _bytes;
  int _offset = 0;

  int uint32() {
    if (_bytes.length - _offset < 4) {
      throw const FormatException('Field cut short');
    }
    final value = ByteData.sublistView(_bytes, _offset).getUint32(0);
    _offset += 4;
    return value;
  }

  Uint8List string() {
    final length = uint32();
    if (length > _bytes.length - _offset) {
      throw const FormatException('Field cut short');
    }
    final value = Uint8List.sublistView(_bytes, _offset, _offset + length);
    _offset += length;
    return value;
  }
}
