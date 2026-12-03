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
List<AuditFinding> scanSource(
  String path,
  String content, {
  List<AuditRule>? rules,
}) {
  if (content.contains(ignoreFileMarker)) return const [];
  final activeRules = rules ?? cnsaAuditRules;
  final findings = <AuditFinding>[];
  final lines = content.split('\n');
  var previousLineIgnores = false;

  for (var index = 0; index < lines.length; index++) {
    final line = lines[index];
    final ignores = line.contains(ignoreLineMarker);
    if (!ignores && !previousLineIgnores) {
      final code = _stripComment(line);
      for (final rule in activeRules) {
        for (final match in rule.expression.allMatches(code)) {
          findings.add(
            AuditFinding(
              rule: rule,
              path: path,
              line: index + 1,
              column: match.start + 1,
              match: match.group(0)!,
            ),
          );
        }
      }
    }
    previousLineIgnores = ignores;
  }

  findings.sort((a, b) {
    final byLine = a.line.compareTo(b.line);
    return byLine != 0 ? byLine : a.column.compareTo(b.column);
  });
  return findings;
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
