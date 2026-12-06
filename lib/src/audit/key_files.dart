// The tables below name the very algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';
import 'dart:typed_data';

import '../internal/der.dart';
import 'inventory.dart';
import 'ssh_keys.dart';

/// The file name endings the inventory reads as certificates or key files.
const List<String> keyFileExtensions = [
  '.pem',
  '.crt',
  '.cer',
  '.der',
  '.key',
  '.pub',
  '.p8',
];

/// The OpenSSH files the inventory reads whatever their ending: the lists
/// of keys a server or a client trusts, the default names of user keys and
/// the host keys of a server.
final RegExp _sshFileName = RegExp(
  r'^(?:authorized_keys2?|known_hosts2?|'
  r'id_(?:rsa|dsa|ecdsa|ecdsa_sk|ed25519|ed25519_sk)|'
  r'ssh_host_[a-z0-9]+_key)$',
);

/// Whether the inventory reads the file called [name] as a certificate or a
/// key file.
bool isKeyFileName(String name) {
  final lower = name.toLowerCase();
  return keyFileExtensions.any(lower.endsWith) || _sshFileName.hasMatch(name);
}

/// The algorithms of the public keys, by the object identifier of
/// SubjectPublicKeyInfo and PKCS #8. The key size of RSA and the curve of
/// an elliptic curve key are read from the key itself.
const Map<String, (String, CryptoUse)> _keyAlgorithms = {
  '1.2.840.113549.1.1.1': ('RSA', CryptoUse.unspecified),
  '1.2.840.113549.1.1.10': ('RSA', CryptoUse.signature),
  '1.2.840.10045.2.1': ('Elliptic curve', CryptoUse.unspecified),
  '1.2.840.10040.4.1': ('DSA', CryptoUse.signature),
  '1.2.840.10046.2.1': ('Diffie-Hellman', CryptoUse.keyEstablishment),
  '1.2.840.113549.1.3.1': ('Diffie-Hellman', CryptoUse.keyEstablishment),
  '1.3.101.110': ('X25519', CryptoUse.keyEstablishment),
  '1.3.101.111': ('X448', CryptoUse.keyEstablishment),
  '1.3.101.112': ('Ed25519', CryptoUse.signature),
  '1.3.101.113': ('Ed448', CryptoUse.signature),
  '2.16.840.1.101.3.4.4.1': ('ML-KEM-512', CryptoUse.keyEstablishment),
  '2.16.840.1.101.3.4.4.2': ('ML-KEM-768', CryptoUse.keyEstablishment),
  '2.16.840.1.101.3.4.4.3': ('ML-KEM-1024', CryptoUse.keyEstablishment),
  '2.16.840.1.101.3.4.3.17': ('ML-DSA-44', CryptoUse.signature),
  '2.16.840.1.101.3.4.3.18': ('ML-DSA-65', CryptoUse.signature),
  '2.16.840.1.101.3.4.3.19': ('ML-DSA-87', CryptoUse.signature),
  '1.2.840.113549.1.9.16.3.17': ('LMS', CryptoUse.signature),
  // XMSS and XMSS^MT (RFC 9802, sections 4.2 and 4.3). Both are listed as
  // XMSS, as the source rules list them, and as HSS is listed as LMS.
  '1.3.6.1.5.5.7.6.34': ('XMSS', CryptoUse.signature),
  '1.3.6.1.5.5.7.6.35': ('XMSS', CryptoUse.signature),
};

/// The algorithms with which an issuer signs a certificate, by the object
/// identifier of its signature algorithm. The key size and the curve of the
/// issuer are not in the certificate.
const Map<String, String> _signatureAlgorithms = {
  '1.2.840.113549.1.1.4': 'RSA',
  '1.2.840.113549.1.1.5': 'RSA',
  '1.2.840.113549.1.1.10': 'RSA',
  '1.2.840.113549.1.1.11': 'RSA',
  '1.2.840.113549.1.1.12': 'RSA',
  '1.2.840.113549.1.1.13': 'RSA',
  '1.2.840.113549.1.1.14': 'RSA',
  '1.2.840.10045.4.1': 'ECDSA',
  '1.2.840.10045.4.3.1': 'ECDSA',
  '1.2.840.10045.4.3.2': 'ECDSA',
  '1.2.840.10045.4.3.3': 'ECDSA',
  '1.2.840.10045.4.3.4': 'ECDSA',
  '1.2.840.10040.4.3': 'DSA',
  '2.16.840.1.101.3.4.3.2': 'DSA',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  '2.16.840.1.101.3.4.3.17': 'ML-DSA-44',
  '2.16.840.1.101.3.4.3.18': 'ML-DSA-65',
  '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  '1.2.840.113549.1.9.16.3.17': 'LMS',
  '1.3.6.1.5.5.7.6.34': 'XMSS',
  '1.3.6.1.5.5.7.6.35': 'XMSS',
};

/// The named curves, by object identifier.
const Map<String, String> _curves = {
  '1.2.840.10045.3.1.1': 'P-192',
  '1.3.132.0.33': 'P-224',
  '1.2.840.10045.3.1.7': 'P-256',
  '1.3.132.0.34': 'P-384',
  '1.3.132.0.35': 'P-521',
  '1.3.132.0.10': 'secp256k1',
  '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1',
  '1.3.36.3.3.2.8.1.1.11': 'brainpoolP384r1',
  '1.3.36.3.3.2.8.1.1.13': 'brainpoolP512r1',
};

/// The algorithms of CNSA 2.0 among the names above.
const Set<String> _suiteAlgorithms = {
  'ML-KEM-1024',
  'ML-DSA-87',
  'LMS',
  'XMSS',
};

/// The PEM labels that hold a certificate.
const Set<String> _certificateLabels = {
  'CERTIFICATE',
  'X509 CERTIFICATE',
  'TRUSTED CERTIFICATE',
};

final RegExp _pemBlock = RegExp(
  r'-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----',
);

/// Reads the certificate or key file [bytes] at [path] for the inventory.
///
/// A PEM file can hold several blocks, and each is reported at the line of
/// its `BEGIN` line. OpenSSH keys are read too: one-line public keys, as in
/// `authorized_keys` and `known_hosts`, the blocks of RFC 4716 and OpenSSH
/// private keys, encrypted or not. A file with none of these is read as one
/// DER structure, reported at line 1. Blocks and files that are not a
/// certificate, a SubjectPublicKeyInfo, a PKCS #8 private key, one of the
/// older RSA and EC key formats or an OpenSSH key are skipped, and so are
/// encrypted PKCS #8 private keys, whose algorithm is not visible.
///
/// The match of each sighting says where the name was found: `certificate
/// key`, `certificate signature`, `public key` or `private key`.
List<InventorySighting> scanKeyFile(String path, Uint8List bytes) {
  final text = latin1.decode(bytes);
  final blocks = _pemBlock.allMatches(text).toList();
  final sightings = <InventorySighting>[];
  for (final block in blocks) {
    final line = '\n'.allMatches(text.substring(0, block.start)).length + 1;
    final Uint8List der;
    try {
      der = base64.decode(block[2]!.replaceAll(RegExp(r'\s'), ''));
    } on FormatException {
      continue;
    }
    if (block[1] == 'OPENSSH PRIVATE KEY') {
      try {
        sightings.addAll(_sshSightings(path, scanSshPrivateKey(der, line)));
      } on FormatException {
        continue;
      }
    } else {
      sightings.addAll(_readStructure(path, line, block[1], der));
    }
  }
  sightings.addAll(_sshSightings(path, scanSshPublicKeys(text)));
  if (blocks.isEmpty && sightings.isEmpty) {
    return _readStructure(path, 1, null, bytes);
  }
  // In line order. Sightings of one line keep their order: the key of a
  // certificate comes before its signature.
  final order = [for (var i = 0; i < sightings.length; i++) i]
    ..sort((a, b) {
      final byLine = sightings[a].line.compareTo(sightings[b].line);
      return byLine != 0 ? byLine : a.compareTo(b);
    });
  return [for (final i in order) sightings[i]];
}

/// The sightings of the OpenSSH [keys] found in the file at [path].
Iterable<InventorySighting> _sshSightings(String path, List<SshKey> keys) =>
    keys.map(
      (key) => InventorySighting(
        kind: keyFileKind,
        path: path,
        line: key.line,
        column: key.column,
        match: key.match,
        algorithm: key.algorithm,
        use: key.use,
        inCnsa2: _suiteAlgorithms.contains(key.algorithm),
      ),
    );

/// Reads one DER structure with the PEM [label], or without a label for a
/// DER file, and returns its sightings. Unknown or damaged structures give
/// none.
List<InventorySighting> _readStructure(
  String path,
  int line,
  String? label,
  Uint8List der,
) {
  // Each reading is tried in turn, and one that fails leaves the next one
  // to try. A DER file has no label to say which one it is.
  final attempts = <List<(String, CryptoUse, String)> Function()>[
    if (label == null || _certificateLabels.contains(label))
      () => _certificate(der),
    if (label == null || label == 'PUBLIC KEY')
      () => _publicKeyInfo(der, 'public key'),
    if (label == null || label == 'PRIVATE KEY') () => _privateKeyInfo(der),
    if (label == 'RSA PRIVATE KEY') () => [_rsaPrivateKey(der)],
    if (label == 'RSA PUBLIC KEY')
      () {
        final (name, use) = _rsa(DerReader(der).read(derSequence, 'RSA key'));
        return [(name, use, 'public key')];
      },
    if (label == 'EC PRIVATE KEY') () => [_ecPrivateKey(der)],
  ];
  var found = const <(String, CryptoUse, String)>[];
  for (final attempt in attempts) {
    try {
      found = attempt();
    } on FormatException {
      continue;
    }
    if (found.isNotEmpty) break;
  }
  return [
    for (final (algorithm, use, match) in found)
      InventorySighting(
        kind: keyFileKind,
        path: path,
        line: line,
        column: 1,
        match: match,
        algorithm: algorithm,
        use: use,
        inCnsa2: _suiteAlgorithms.contains(algorithm),
      ),
  ];
}

/// The subject key and the signature algorithm of the X.509 certificate
/// [der] (RFC 5280, section 4.1).
List<(String, CryptoUse, String)> _certificate(Uint8List der) {
  final outer = DerReader(der);
  final certificate = DerReader(outer.read(derSequence, 'Certificate'));
  outer.expectEnd('Certificate');
  final tbs = DerReader(certificate.read(derSequence, 'TBSCertificate'));
  final signature = DerReader(
    certificate.read(derSequence, 'signatureAlgorithm'),
  );
  final signatureOid = _oid(signature.read(derObjectIdentifier, 'algorithm'));

  if (tbs.nextTag == 0xa0) tbs.read(0xa0, 'version');
  tbs
    ..read(derInteger, 'serialNumber')
    ..read(derSequence, 'signature')
    ..read(derSequence, 'issuer')
    ..read(derSequence, 'validity')
    ..read(derSequence, 'subject');
  final subjectKey = _publicKeyInfo(
    tbs.read(derSequence, 'subjectPublicKeyInfo'),
    'certificate key',
    wrapped: false,
  );
  if (subjectKey.isEmpty) return const [];

  final signer = _signatureAlgorithms[signatureOid];
  return [
    ...subjectKey,
    if (signer != null) (signer, CryptoUse.signature, 'certificate signature'),
  ];
}

/// The algorithm of the SubjectPublicKeyInfo [der] (RFC 5280, section
/// 4.1.2.7). [wrapped] says whether [der] still has its SEQUENCE header.
List<(String, CryptoUse, String)> _publicKeyInfo(
  Uint8List der,
  String match, {
  bool wrapped = true,
}) {
  final DerReader info;
  if (wrapped) {
    final outer = DerReader(der);
    info = DerReader(outer.read(derSequence, 'SubjectPublicKeyInfo'));
    outer.expectEnd('SubjectPublicKeyInfo');
  } else {
    info = DerReader(der);
  }
  final algorithm = DerReader(info.read(derSequence, 'algorithm'));
  final oid = _oid(algorithm.read(derObjectIdentifier, 'algorithm'));
  final known = _keyAlgorithms[oid];
  if (known == null) return const [];
  final key = info.read(derBitString, 'subjectPublicKey');
  var (name, use) = known;
  if (name == 'RSA') {
    if (key.isEmpty || key[0] != 0) {
      throw const FormatException('subjectPublicKey has unused bits');
    }
    final rsaKey = DerReader(Uint8List.sublistView(key, 1));
    (name, _) = _rsa(rsaKey.read(derSequence, 'RSAPublicKey'));
  } else if (name == 'Elliptic curve') {
    name = _curveName(algorithm);
  }
  return [(name, use, match)];
}

/// The algorithm of the PKCS #8 private key [der] (RFC 5958). An encrypted
/// one has a different structure and gives a [FormatException].
List<(String, CryptoUse, String)> _privateKeyInfo(Uint8List der) {
  final outer = DerReader(der);
  final info = DerReader(outer.read(derSequence, 'PrivateKeyInfo'));
  outer.expectEnd('PrivateKeyInfo');
  info.read(derInteger, 'version');
  final algorithm = DerReader(info.read(derSequence, 'privateKeyAlgorithm'));
  final oid = _oid(algorithm.read(derObjectIdentifier, 'algorithm'));
  final known = _keyAlgorithms[oid];
  if (known == null) return const [];
  var (name, use) = known;
  if (name == 'RSA') {
    final key = DerReader(info.read(derOctetString, 'privateKey'));
    (name, _, _) = _rsaPrivateKey(
      key.read(derSequence, 'RSAPrivateKey'),
      false,
    );
  } else if (name == 'Elliptic curve') {
    name = _curveName(algorithm);
  }
  return [(name, use, 'private key')];
}

/// The RSA private key of PKCS #1 (RFC 8017, appendix A.1.2). [wrapped]
/// says whether [der] still has its SEQUENCE header.
(String, CryptoUse, String) _rsaPrivateKey(
  Uint8List der, [
  bool wrapped = true,
]) {
  final key = DerReader(
    wrapped ? DerReader(der).read(derSequence, 'RSAPrivateKey') : der,
  )..read(derInteger, 'version');
  final modulus = key.read(derInteger, 'modulus');
  return (
    'RSA-${unsignedBitLength(modulus)}',
    CryptoUse.unspecified,
    'private key',
  );
}

/// The RSA public key of PKCS #1 (RFC 8017, appendix A.1.1), without its
/// SEQUENCE header.
(String, CryptoUse) _rsa(Uint8List content) {
  final modulus = DerReader(content).read(derInteger, 'modulus');
  return ('RSA-${unsignedBitLength(modulus)}', CryptoUse.unspecified);
}

/// The EC private key of SEC 1 (RFC 5915). The curve is in the optional
/// field `[0]`.
(String, CryptoUse, String) _ecPrivateKey(Uint8List der) {
  final key = DerReader(DerReader(der).read(derSequence, 'ECPrivateKey'))
    ..read(derInteger, 'version')
    ..read(derOctetString, 'privateKey');
  var name = 'Elliptic curve';
  if (key.nextTag == 0xa0) {
    final parameters = DerReader(key.read(0xa0, 'parameters'));
    if (parameters.nextTag == derObjectIdentifier) {
      final oid = _oid(parameters.read(derObjectIdentifier, 'namedCurve'));
      name = _curves[oid] ?? name;
    }
  }
  return (name, CryptoUse.unspecified, 'private key');
}

/// The curve named in the parameters left in [algorithm], or `Elliptic
/// curve` when they name none.
String _curveName(DerReader algorithm) {
  if (algorithm.nextTag != derObjectIdentifier) return 'Elliptic curve';
  final oid = _oid(algorithm.read(derObjectIdentifier, 'namedCurve'));
  return _curves[oid] ?? 'Elliptic curve';
}

/// The dotted form of the OBJECT IDENTIFIER [content] (X.690, 8.19).
String _oid(Uint8List content) {
  if (content.isEmpty) throw const FormatException('Empty object identifier');
  final arcs = <int>[];
  var value = 0;
  for (final byte in content) {
    if (value > 0x00ffffffffffff) {
      throw const FormatException('Object identifier arc too large');
    }
    value = (value << 7) | (byte & 0x7f);
    if (byte & 0x80 == 0) {
      arcs.add(value);
      value = 0;
    }
  }
  if (content.last & 0x80 != 0) {
    throw const FormatException('Object identifier cut short');
  }
  final first = arcs.first < 80 ? arcs.first ~/ 40 : 2;
  return [first, arcs.first - first * 40, ...arcs.skip(1)].join('.');
}
