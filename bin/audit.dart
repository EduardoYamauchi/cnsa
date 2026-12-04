// Command line entry point of the CNSA 2.0 audit.
//
// Usage: dart run cnsa:audit [options] [paths]

import 'dart:io';

import 'package:cnsa/src/audit/inventory.dart';
import 'package:cnsa/src/audit/options.dart';
import 'package:cnsa/src/audit/pubspec.dart';
import 'package:cnsa/src/audit/report.dart';
import 'package:cnsa/src/audit/scanner.dart';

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

  final files = <File>[];
  for (final path in options.paths) {
    final type = FileSystemEntity.typeSync(path);
    if (type == FileSystemEntityType.notFound) {
      stderr.writeln('No such file or directory: $path');
      exitCode = 64;
      return;
    }
    if (type == FileSystemEntityType.directory) {
      _collectFiles(Directory(path), files);
    } else {
      files.add(File(path));
    }
  }
  files.sort((a, b) => a.path.compareTo(b.path));

  final findings = <AuditFinding>[];
  final sightings = <InventorySighting>[];
  for (final file in files) {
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
      if (options.inventory) {
        sightings.addAll(scanForInventory(path, content));
      }
    }
  }

  final report = AuditReport(
    findings: findings,
    filesScanned: files.length,
    inventory: options.inventory
        ? buildInventory(findings, sightings: sightings)
        : null,
  );
  stdout.writeln(switch (options.format) {
    AuditFormat.text => report.toText(),
    AuditFormat.json => report.toJson(),
  });
  if (report.failsAt(options.failOn)) exitCode = 1;
}

/// Adds every `.dart` file and every `pubspec.yaml` under [directory] to
/// [files], skipping hidden directories and build output.
void _collectFiles(Directory directory, List<File> files) {
  for (final entity in directory.listSync(followLinks: false)) {
    final name = _name(entity);
    if (entity is Directory) {
      if (name.startsWith('.') || _skippedDirectories.contains(name)) continue;
      _collectFiles(entity, files);
    } else if (entity is File &&
        (name.endsWith('.dart') || name == pubspecFileName)) {
      files.add(entity);
    }
  }
}

/// The last segment of the path of [entity].
String _name(FileSystemEntity entity) =>
    entity.uri.pathSegments.lastWhere((segment) => segment.isNotEmpty);

String _displayPath(String path) =>
    path.startsWith('./') ? path.substring(2) : path;
