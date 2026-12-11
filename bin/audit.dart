// Command line entry point of the CNSA 2.0 audit.
//
// Usage: dart run cnsa:audit [options] [paths]

import 'dart:io';
import 'dart:math';

import 'package:cnsa/src/audit/cbom.dart';
import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/key_files.dart';
import 'package:cnsa/src/audit/options.dart';
import 'package:cnsa/src/audit/pubspec.dart';
import 'package:cnsa/src/audit/report.dart';
import 'package:cnsa/src/audit/rules.dart';
import 'package:cnsa/src/audit/sarif.dart';
import 'package:cnsa/src/audit/scanner.dart';
import 'package:cnsa/src/audit/ssh_config.dart';
import 'package:cnsa/src/audit/tls_config.dart';

/// Directories that never hold source worth auditing.
const _skippedDirectories = {'build', 'node_modules', 'Pods'};

void main(List<String> arguments) {
  final AuditOptions options;
  try {
    options = AuditOptions.parse(arguments);
  } on FormatException catch (error) {
    stderr
      ..writeln(error.message)
      ..writeln()
      ..writeln(AuditOptions.usage);
    exitCode = 64;
    return;
  }

  if (options.showHelp) {
    stdout.writeln(AuditOptions.usage);
    return;
  }
  if (options.listRules) {
    stdout.writeln(AuditOptions.describeRules());
    return;
  }

  final wantsInventory =
      options.inventory || options.format == AuditFormat.cyclonedx;
  final files = <File>[];
  for (final path in options.paths) {
    final type = FileSystemEntity.typeSync(path);
    if (type == FileSystemEntityType.notFound) {
      stderr.writeln('No such file or directory: $path');
      exitCode = 64;
      return;
    }
    if (type == FileSystemEntityType.directory) {
      _collectFiles(Directory(path), files, keyFiles: wantsInventory);
    } else {
      files.add(File(path));
    }
  }
  files.sort((a, b) => a.path.compareTo(b.path));

  final findings = <AuditFinding>[];
  final sightings = <InventorySighting>[];
  for (final file in files) {
    if (wantsInventory && isKeyFileName(_name(file))) {
      try {
        sightings.addAll(
          scanKeyFile(_displayPath(file.path), file.readAsBytesSync()),
        );
      } on FileSystemException {
        // Not readable. There is nothing to record from it.
      }
      continue;
    }
    if (wantsInventory && isSshConfigPath(file.path)) {
      try {
        sightings.addAll(
          scanSshConfig(_displayPath(file.path), file.readAsStringSync()),
        );
      } on FileSystemException {
        // Not readable as text. There is nothing to record from it.
      }
      continue;
    }
    if (wantsInventory && isTlsConfigPath(file.path)) {
      try {
        sightings.addAll(
          scanTlsConfig(_displayPath(file.path), file.readAsStringSync()),
        );
      } on FileSystemException {
        // Not readable as text. There is nothing to record from it.
      }
      continue;
    }
    final String content;
    try {
      content = file.readAsStringSync();
    } on FileSystemException {
      // Not readable as text. There is nothing to audit in it.
      continue;
    }
    final path = _displayPath(file.path);
    if (_name(file) == pubspecFileName) {
      findings.addAll(scanPubspec(path, content));
    } else {
      findings.addAll(scanSource(path, content));
      if (wantsInventory) {
        sightings.addAll(scanForInventory(path, content));
      }
    }
  }

  final inventory = wantsInventory
      ? buildInventory(findings, sightings: sightings)
      : null;
  final report = AuditReport(
    findings: findings,
    filesScanned: files.length,
    inventory: options.inventory ? inventory : null,
  );
  stdout.writeln(switch (options.format) {
    AuditFormat.text => report.toText(),
    AuditFormat.json => report.toJson(),
    AuditFormat.cyclonedx => cycloneDxBom(
      inventory!,
      serialNumber: _randomUuid(),
      timestamp: DateTime.now(),
    ),
    AuditFormat.sarif => sarifLog(
      findings,
      rules: [...cnsaAuditRules, ...cnsaDependencyRules],
    ),
  });
  if (report.failsAt(options.failOn)) exitCode = 1;
}

/// Adds every `.dart` file and every `pubspec.yaml` under [directory] to
/// [files], skipping hidden directories and build output. With [keyFiles]
/// it adds the certificates, key files, OpenSSH configuration files and TLS
/// configuration files too.
void _collectFiles(
  Directory directory,
  List<File> files, {
  required bool keyFiles,
}) {
  for (final entity in directory.listSync(followLinks: false)) {
    final name = _name(entity);
    if (entity is Directory) {
      if (name.startsWith('.') || _skippedDirectories.contains(name)) continue;
      _collectFiles(entity, files, keyFiles: keyFiles);
    } else if (entity is File &&
        (name.endsWith('.dart') ||
            name == pubspecFileName ||
            (keyFiles &&
                (isKeyFileName(name) ||
                    isSshConfigPath(entity.path) ||
                    isTlsConfigPath(entity.path))))) {
      files.add(entity);
    }
  }
}

/// A random UUID of version 4 (RFC 9562), for the serial number of a bill
/// of materials.
String _randomUuid() {
  final random = Random.secure();
  final bytes = [for (var i = 0; i < 16; i++) random.nextInt(256)];
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  final hex = [
    for (final byte in bytes) byte.toRadixString(16).padLeft(2, '0'),
  ].join();
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
      '${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
}

/// The last segment of the path of [entity].
String _name(FileSystemEntity entity) =>
    entity.uri.pathSegments.lastWhere((segment) => segment.isNotEmpty);

String _displayPath(String path) =>
    path.startsWith('./') ? path.substring(2) : path;
