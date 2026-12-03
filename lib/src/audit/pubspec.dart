import 'rules.dart';
import 'scanner.dart';

/// Name of the file that [scanPubspec] understands.
const String pubspecFileName = 'pubspec.yaml';

/// The sections whose packages end up in the built application.
const Set<String> _sections = {'dependencies', 'dependency_overrides'};

final RegExp _topLevelKey = RegExp(r'^([A-Za-z_]+)\s*:(.*)$');
final RegExp _entry = RegExp('^(\\s+["\']?)([A-Za-z0-9_]+)["\']?\\s*:');
final RegExp _flowEntry = RegExp(
  '(?:[{,]\\s*["\']?)([A-Za-z0-9_]+)["\']?\\s*:',
);

/// Applies [rules] to the package names that the `pubspec.yaml` text
/// [content] lists as dependencies and returns what they found, in source
/// order.
///
/// Only `dependencies` and `dependency_overrides` are read. Development
/// dependencies do not ship with the application. Packages that come in
/// through another dependency are not in this file and are not reported.
///
/// The ignore comments of [scanSource] work here too, written with `#`.
List<AuditFinding> scanPubspec(
  String path,
  String content, {
  List<AuditRule>? rules,
}) {
  if (content.contains(ignoreFileMarker)) return const [];
  final activeRules = rules ?? cnsaDependencyRules;
  final findings = <AuditFinding>[];
  final lines = content.split('\n');
  var inSection = false;
  int? entryIndent;
  var previousLineIgnores = false;

  void check(String name, int index, int column) {
    for (final rule in activeRules) {
      if (!rule.expression.hasMatch(name)) continue;
      findings.add(
        AuditFinding(
          rule: rule,
          path: path,
          line: index + 1,
          column: column + 1,
          match: name,
        ),
      );
    }
  }

  for (var index = 0; index < lines.length; index++) {
    final ignores = lines[index].contains(ignoreLineMarker);
    final silenced = ignores || previousLineIgnores;
    previousLineIgnores = ignores;

    final line = _stripComment(lines[index]);
    if (line.trim().isEmpty) continue;

    final topLevel = _topLevelKey.firstMatch(line);
    if (topLevel != null) {
      inSection = _sections.contains(topLevel.group(1));
      entryIndent = null;
      // A section written on one line, as in `dependencies: {a: 1, b: 2}`.
      if (inSection && !silenced) {
        for (final match in _flowEntry.allMatches(line)) {
          final name = match.group(1)!;
          check(name, index, match.end - name.length - 1);
        }
      }
      continue;
    }
    if (!inSection) continue;

    // Package names sit one level below the section. Deeper lines describe
    // where a package comes from.
    final indent = line.length - line.trimLeft().length;
    entryIndent ??= indent;
    if (indent != entryIndent) continue;
    final entry = _entry.firstMatch(line);
    if (entry == null || silenced) continue;
    check(entry.group(2)!, index, entry.group(1)!.length);
  }
  return findings;
}

/// Returns [line] without its trailing `#` comment.
///
/// YAML starts a comment at a `#` that begins the line or follows a space,
/// so the `#` of a URL fragment is kept.
String _stripComment(String line) {
  for (var i = 0; i < line.length; i++) {
    if (line[i] == '#' &&
        (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
      return line.substring(0, i);
    }
  }
  return line;
}
