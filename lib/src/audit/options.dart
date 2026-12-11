import 'rules.dart';

/// Output formats of the audit command.
enum AuditFormat {
  /// One finding per line, for people.
  text,

  /// A JSON document, for tools.
  json,

  /// The inventory as a CycloneDX bill of materials, for the tools that
  /// read that format.
  cyclonedx,

  /// The findings as a SARIF 2.1.0 log, for code scanning services.
  sarif,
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
    this.inventory = false,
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
    var inventory = false;

    for (final argument in arguments) {
      switch (argument) {
        case '-h' || '--help':
          showHelp = true;
        case '--list-rules':
          listRules = true;
        case '--inventory':
          inventory = true;
        case '--format=text':
          format = AuditFormat.text;
        case '--format=json':
          format = AuditFormat.json;
        case '--format=cyclonedx':
          format = AuditFormat.cyclonedx;
        case '--format=sarif':
          format = AuditFormat.sarif;
        case '--fail-on=note':
          failOn = AuditSeverity.note;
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
      inventory: inventory,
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

  /// Whether to add the inventory of public-key algorithms to the report.
  final bool inventory;

  /// The text printed for `--help`.
  static const String usage = '''
Finds cryptographic algorithms outside CNSA 2.0 in Dart source code and
cryptography packages in the dependencies of pubspec.yaml.

Usage: dart run cnsa:audit [options] [paths]

Paths are files or directories. The default is the current directory. In a
directory the audit reads every .dart file and every pubspec.yaml, and with
--inventory or --format=cyclonedx the certificates and key files too.

Options:
  --format=text|json|cyclonedx|sarif
                                Output format. Default: text. cyclonedx
                                prints the inventory, and only the
                                inventory, as a CycloneDX 1.6 bill of
                                materials. sarif prints the findings as a
                                SARIF 2.1.0 log for code scanning.
  --fail-on=note|warning|error|never
                                Lowest severity that gives exit code 1.
                                Default: warning.
  --inventory                   Add the inventory of public-key algorithms:
                                which ones the files name for key
                                establishment and for signatures, how
                                often and where. It also reads the keys of
                                certificates and key files (.pem, .crt,
                                .cer, .der, .key, .pub, .p8). In JSON it is
                                the field "inventory".
  --list-rules                  Print the rules and exit.
  -h, --help                    Print this text and exit.

Exit codes: 0 nothing to report, 1 findings, 64 bad arguments.

Silence a line with a comment on it or on the line above:
  // cnsa-audit: ignore
Silence a whole file with a comment anywhere in it:
  // cnsa-audit: ignore-file
In pubspec.yaml the same comments start with #.

The audit reads names in code and string literals. It skips comments. In
pubspec.yaml it reads dependencies and dependency_overrides, not
dev_dependencies and not the packages those dependencies bring in. A note
never changes the exit code. A finding is a place to review, not proof of a
problem, and a clean report does not prove that a project is compliant.

The inventory also lists the CNSA 2.0 algorithms it sees, which are not
findings. It leaves out what an ignore comment silences. Keys of
certificates and key files are in the inventory only: they are not
findings and do not change the exit code. OpenSSH keys are read, in
authorized_keys and known_hosts too, and so are the algorithm lists of
sshd_config, ssh_config and the .conf files of their .d directories. In
the configuration of nginx, Apache httpd, HAProxy and OpenSSL it reads the
lists of TLS groups and signature schemes, not the cipher suites.
Encrypted PKCS #8 private keys and PKCS #12 files are not read.''';

  /// The text printed for `--list-rules`.
  static String describeRules() {
    final buffer = StringBuffer();
    for (final rule in [...cnsaAuditRules, ...cnsaDependencyRules]) {
      buffer.writeln(
        '${rule.id.padRight(25)} ${rule.severity.name.padRight(8)} '
        '${rule.problem} ${rule.advice}',
      );
    }
    return buffer.toString().trimRight();
  }
}
