import 'dart:convert';

import 'rules.dart';
import 'scanner.dart';

/// The outcome of auditing a set of files.
final class AuditReport {
  /// Creates a report from the [findings] in [filesScanned] files.
  AuditReport({required this.findings, required this.filesScanned});

  /// Everything the rules matched.
  final List<AuditFinding> findings;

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
    buffer.write(_summary());
    return buffer.toString();
  }

  /// Version of the layout of [toJson].
  ///
  /// It goes up when a field is removed or changes its meaning. New fields
  /// can appear without a new version, so readers should skip fields they
  /// do not know.
  static const int jsonSchemaVersion = 1;

  /// Renders the report as JSON for other tools.
  ///
  /// The first field, `schemaVersion`, is [jsonSchemaVersion].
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
