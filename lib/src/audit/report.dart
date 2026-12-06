import 'dart:convert';

import 'inventory.dart';
import 'rules.dart';
import 'scanner.dart';

/// The outcome of auditing a set of files.
final class AuditReport {
  /// Creates a report from the [findings] in [filesScanned] files.
  ///
  /// With an [inventory], [toText] and [toJson] also list the public-key
  /// algorithms of the project. Without one they print what version 1.0.0
  /// printed.
  AuditReport({
    required this.findings,
    required this.filesScanned,
    this.inventory,
  });

  /// Everything the rules matched.
  final List<AuditFinding> findings;

  /// The public-key algorithms of the project, from [buildInventory], or
  /// `null` when the inventory was not asked for.
  final List<InventoryEntry>? inventory;

  /// Number of files that were read.
  final int filesScanned;

  /// Number of findings with severity [AuditSeverity.error].
  int get errorCount => _count(AuditSeverity.error);

  /// Number of findings with severity [AuditSeverity.warning].
  int get warningCount => _count(AuditSeverity.warning);

  /// Number of findings with severity [AuditSeverity.note].
  int get noteCount => _count(AuditSeverity.note);

  int _count(AuditSeverity severity) =>
      findings.where((finding) => finding.rule.severity == severity).length;

  /// Whether the audit should fail when [threshold] is the lowest severity
  /// that counts as a failure. A `null` threshold never fails.
  bool failsAt(AuditSeverity? threshold) => switch (threshold) {
    null => false,
    AuditSeverity.error => errorCount > 0,
    AuditSeverity.warning => errorCount + warningCount > 0,
    AuditSeverity.note => findings.isNotEmpty,
  };

  /// Renders the report for a terminal, one finding per line.
  String toText() {
    final buffer = StringBuffer();
    for (final finding in findings) {
      final rule = finding.rule;
      buffer.writeln(
        '${finding.path}:${finding.line}:${finding.column}  '
        '${rule.severity.name}  ${rule.id}  '
        '${rule.problem} ${rule.advice}',
      );
    }
    if (findings.isNotEmpty) buffer.writeln();
    final inventory = this.inventory;
    if (inventory != null) _writeInventory(buffer, inventory);
    buffer.write(_summary());
    return buffer.toString();
  }

  /// Writes the [inventory] as text: a group for each use, an algorithm
  /// with its count on one line, then its places.
  static void _writeInventory(
    StringBuffer buffer,
    List<InventoryEntry> inventory,
  ) {
    buffer.writeln('Inventory of public-key algorithms');
    if (inventory.isEmpty) {
      buffer
        ..writeln()
        ..writeln('No public-key algorithm is named in the files.');
    }
    CryptoUse? group;
    for (final entry in inventory) {
      if (entry.use != group) {
        group = entry.use;
        buffer
          ..writeln()
          ..writeln(entry.use.heading);
      }
      final places = entry.count == 1 ? '1 place' : '${entry.count} places';
      // An algorithm seen only in key files has no rule to name.
      final status = entry.inCnsa2
          ? 'part of CNSA 2.0'
          : entry.rules.isEmpty
          ? 'outside CNSA 2.0'
          : 'outside CNSA 2.0 (${entry.rules.join(', ')})';
      buffer.writeln('  ${entry.algorithm}  $places  $status');
      for (final location in entry.locations) {
        buffer.writeln(
          '    ${location.path}:${location.line}:${location.column}  '
          '${location.match}',
        );
      }
    }
    buffer.writeln();
  }

  /// Version of the layout of [toJson].
  ///
  /// It goes up when a field is removed or changes its meaning. New fields
  /// can appear without a new version, so readers should skip fields they
  /// do not know.
  static const int jsonSchemaVersion = 1;

  /// Renders the report as JSON for other tools.
  ///
  /// The first field, `schemaVersion`, is [jsonSchemaVersion]. The last
  /// field, `inventory`, is present only when the report has an
  /// [inventory].
  String toJson() => const JsonEncoder.withIndent('  ').convert({
    'schemaVersion': jsonSchemaVersion,
    'filesScanned': filesScanned,
    'errors': errorCount,
    'warnings': warningCount,
    'notes': noteCount,
    'findings': [
      for (final finding in findings)
        {
          'file': finding.path,
          'line': finding.line,
          'column': finding.column,
          'rule': finding.rule.id,
          'severity': finding.rule.severity.name,
          'match': finding.match,
          'problem': finding.rule.problem,
          'advice': finding.rule.advice,
        },
    ],
    if (inventory case final inventory?)
      'inventory': [
        for (final entry in inventory)
          {
            'algorithm': entry.algorithm,
            'use': entry.use.jsonName,
            'inCnsa2': entry.inCnsa2,
            'rules': entry.rules,
            'count': entry.count,
            'locations': [
              for (final location in entry.locations)
                {
                  'file': location.path,
                  'line': location.line,
                  'column': location.column,
                  'match': location.match,
                },
            ],
          },
      ],
  });

  String _summary() {
    final files = filesScanned == 1 ? '1 file' : '$filesScanned files';
    if (findings.isEmpty) {
      return 'No algorithms outside CNSA 2.0 found in $files.';
    }
    final errors = errorCount == 1 ? '1 error' : '$errorCount errors';
    final warnings = warningCount == 1 ? '1 warning' : '$warningCount warnings';
    final notes = switch (noteCount) {
      0 => '',
      1 => ', 1 note',
      _ => ', $noteCount notes',
    };
    return '$errors and $warnings$notes in $files.';
  }
}
