import 'rules.dart';

/// Output formats of the audit command.
enum AuditFormat {
  /// One finding per line, for people.
  text,

  /// A JSON document, for tools.
  json,
}

/// What the user asked the audit command to do.
final class AuditOptions {
  /// Creates options with explicit values.
  const AuditOptions({
    this.paths = const ['.'],
    this.format = AuditFormat.text,
    this.failOn = AuditSeverity.warning,
    this.showHelp = false,
    this.listRules = false,
  });

  /// Parses command line [arguments].
  ///
  /// Throws [FormatException] with a message for the user when an argument
  /// is not understood.
  factory AuditOptions.parse(List<String> arguments) {
    final paths = <String>[];
    var format = AuditFormat.text;
    AuditSeverity? failOn = AuditSeverity.warning;
    var showHelp = false;
    var listRules = false;

    for (final argument in arguments) {
      switch (argument) {
        case '-h' || '--help':
          showHelp = true;
        case '--list-rules':
          listRules = true;
        case '--format=text':
          format = AuditFormat.text;
        case '--format=json':
          format = AuditFormat.json;
        case '--fail-on=warning':
          failOn = AuditSeverity.warning;
        case '--fail-on=error':
          failOn = AuditSeverity.error;
        case '--fail-on=never':
          failOn = null;
        default:
          if (argument.startsWith('-')) {
            throw FormatException('Unknown option: $argument');
          }
          paths.add(argument);
      }
    }

    return AuditOptions(
      paths: paths.isEmpty ? const ['.'] : List.unmodifiable(paths),
      format: format,
      failOn: failOn,
      showHelp: showHelp,
      listRules: listRules,
    );
  }

  /// Files and directories to audit.
  final List<String> paths;

  /// How to print the report.
  final AuditFormat format;

  /// Lowest severity that makes the command exit with a failure, or `null`
  /// to always succeed.
  final AuditSeverity? failOn;

  /// Whether to print the usage text and stop.
  final bool showHelp;

  /// Whether to print the rules and stop.
  final bool listRules;

  /// The text printed for `--help`.
  static const String usage = '''
Finds cryptographic algorithms outside CNSA 2.0 in Dart source code.

Usage: dart run cnsa:audit [options] [paths]

Paths are files or directories. The default is the current directory.

Options:
  --format=text|json            Output format. Default: text.
  --fail-on=warning|error|never Lowest severity that gives exit code 1.
                                Default: warning.
  --list-rules                  Print the rules and exit.
  -h, --help                    Print this text and exit.

Exit codes: 0 nothing to report, 1 findings, 64 bad arguments.

Silence a line with a comment on it or on the line above:
  // cnsa-audit: ignore
Silence a whole file with a comment anywhere in it:
  // cnsa-audit: ignore-file

The audit reads names in code and string literals. It skips comments. A
finding is a place to review, not proof of a problem, and a clean report
does not prove that a project is compliant.''';

  /// The text printed for `--list-rules`.
  static String describeRules() {
    final buffer = StringBuffer();
    for (final rule in cnsaAuditRules) {
      buffer.writeln(
        '${rule.id.padRight(18)} ${rule.severity.name.padRight(8)} '
        '${rule.problem} ${rule.advice}',
      );
    }
    return buffer.toString().trimRight();
  }
}
