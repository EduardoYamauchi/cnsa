import 'dart:convert';

import 'rules.dart';
import 'scanner.dart';

/// The version of SARIF that [sarifLog] writes.
const String sarifVersion = '2.1.0';

/// The name of the tool in the log.
const String sarifToolName = 'cnsa-audit';

/// Renders [findings] as a SARIF 2.1.0 log (OASIS Static Analysis Results
/// Interchange Format), the format that code scanning services read.
///
/// The log has one run. Its tool lists every rule in [rules], and each
/// finding is a result that points to its rule by identifier and index,
/// with the severity as the level and the problem and advice of the rule as
/// the message. A relative path stays relative, so the service resolves it
/// against the root of the repository.
String sarifLog(List<AuditFinding> findings, {required List<AuditRule> rules}) {
  final index = {for (final (i, rule) in rules.indexed) rule.id: i};
  return const JsonEncoder.withIndent('  ').convert({
    r'$schema': 'https://json.schemastore.org/sarif-$sarifVersion.json',
    'version': sarifVersion,
    'runs': [
      {
        'tool': {
          'driver': {
            'name': sarifToolName,
            'informationUri': 'https://pub.dev/packages/cnsa',
            'rules': [
              for (final rule in rules)
                {
                  'id': rule.id,
                  'shortDescription': {'text': rule.problem},
                  'help': {'text': rule.advice},
                  'defaultConfiguration': {'level': _level(rule.severity)},
                },
            ],
          },
        },
        'results': [
          for (final finding in findings)
            {
              'ruleId': finding.rule.id,
              'ruleIndex': ?index[finding.rule.id],
              'level': _level(finding.rule.severity),
              'message': {
                'text': '${finding.rule.problem} ${finding.rule.advice}',
              },
              'locations': [
                {
                  'physicalLocation': {
                    'artifactLocation': {'uri': _uri(finding.path)},
                    'region': {
                      'startLine': finding.line,
                      'startColumn': finding.column,
                      'endColumn': finding.column + finding.match.length,
                    },
                  },
                },
              ],
            },
        ],
      },
    ],
  });
}

/// The SARIF level of [severity].
String _level(AuditSeverity severity) => switch (severity) {
  AuditSeverity.error => 'error',
  AuditSeverity.warning => 'warning',
  AuditSeverity.note => 'note',
};

/// The URI of [path]: relative with forward slashes, or a `file` URI for
/// an absolute path, with the characters a URI cannot hold escaped.
String _uri(String path) {
  final slashed = path.replaceAll(r'\', '/');
  final isAbsolute =
      slashed.startsWith('/') || RegExp('^[A-Za-z]:/').hasMatch(slashed);
  if (!isAbsolute) return Uri(path: slashed).toString();
  return Uri.file(path, windows: !slashed.startsWith('/')).toString();
}
