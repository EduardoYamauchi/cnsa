import 'rules.dart';

/// One place in the source where a rule matched.
final class AuditFinding {
  /// Creates a finding.
  const AuditFinding({
    required this.rule,
    required this.path,
    required this.line,
    required this.column,
    required this.match,
  });

  /// The rule that matched.
  final AuditRule rule;

  /// Path of the file, as given to [scanSource].
  final String path;

  /// Line number, starting at 1.
  final int line;

  /// Column number, starting at 1.
  final int column;

  /// The text that matched.
  final String match;
}

/// Comment that silences the audit for its own line and the next one.
const String ignoreLineMarker = 'cnsa-audit: ignore';

/// Comment that silences the audit for the whole file.
const String ignoreFileMarker = 'cnsa-audit: ignore-file';

/// Applies [rules] to the Dart source [content] and returns what they found,
/// in source order.
///
/// Comments are not checked, so prose that mentions an algorithm is not a
/// finding. Code and string literals are. The check is textual: it reports
/// names, not behaviour, so a finding is a place to look and not a verdict.
///
/// Two rules can match the same text. Their findings then come in the order
/// of the rules.
List<AuditFinding> scanSource(
  String path,
  String content, {
  List<AuditRule>? rules,
}) {
  final activeRules = rules ?? cnsaAuditRules;
  final findings = <(int, AuditFinding)>[];

  for (final (line, code) in auditedLines(content)) {
    for (final (order, rule) in activeRules.indexed) {
      if (rule.gate case final gate? when !gate.hasMatch(code)) continue;
      for (final match in rule.expression.allMatches(code)) {
        findings.add((
          order,
          AuditFinding(
            rule: rule,
            path: path,
            line: line,
            column: match.start + 1,
            match: match.group(0)!,
          ),
        ));
      }
    }
  }

  findings.sort((a, b) {
    final byLine = a.$2.line.compareTo(b.$2.line);
    if (byLine != 0) return byLine;
    final byColumn = a.$2.column.compareTo(b.$2.column);
    return byColumn != 0 ? byColumn : a.$1.compareTo(b.$1);
  });
  return [for (final (_, finding) in findings) finding];
}

/// The lines of the Dart source [content] that the audit reads: the number
/// of each line, starting at 1, and its code without the trailing comment.
///
/// A file with [ignoreFileMarker] has no such lines. A line with
/// [ignoreLineMarker] is left out, and so is the line after it.
Iterable<(int, String)> auditedLines(String content) sync* {
  if (content.contains(ignoreFileMarker)) return;
  final lines = content.split('\n');
  var previousLineIgnores = false;
  for (var index = 0; index < lines.length; index++) {
    final ignores = lines[index].contains(ignoreLineMarker);
    if (!ignores && !previousLineIgnores) {
      yield (index + 1, _stripComment(lines[index]));
    }
    previousLineIgnores = ignores;
  }
}

/// Returns [line] without its trailing `//` comment.
///
/// Slashes inside a string literal, as in a URL, do not start a comment.
String _stripComment(String line) {
  String? quote;
  for (var i = 0; i < line.length; i++) {
    final character = line[i];
    if (quote != null) {
      if (character == r'\') {
        i++;
      } else if (character == quote) {
        quote = null;
      }
    } else if (character == '"' || character == "'") {
      quote = character;
    } else if (character == '/' && i + 1 < line.length && line[i + 1] == '/') {
      return line.substring(0, i);
    }
  }
  return line;
}
