// Guards the promise that this package has no runtime dependency.

@TestOn('vm')
library;

import 'dart:io';

import 'package:test/test.dart';

/// The top-level sections of a pubspec, each with the keys one level
/// below it.
///
/// It reads only the subset of YAML that `pubspec.yaml` uses. An inline
/// value such as `dependencies: {http: any}` counts as an entry of its own.
Map<String, List<String>> sectionsOf(String pubspec) {
  final sections = <String, List<String>>{};
  String? current;
  for (final rawLine in pubspec.split('\n')) {
    final line = rawLine.split(' #').first.trimRight();
    if (line.trim().isEmpty || line.trimLeft().startsWith('#')) continue;
    final top = RegExp(r'^([A-Za-z_][A-Za-z0-9_]*):').firstMatch(line);
    if (top != null) {
      current = top.group(1)!;
      final entries = sections.putIfAbsent(current, () => <String>[]);
      final inline = line.substring(top.end).trim();
      if (inline.isNotEmpty) entries.add(inline);
      continue;
    }
    final nested = RegExp(r'^  ([A-Za-z0-9_]+):').firstMatch(line);
    if (nested != null && current != null) {
      sections[current]!.add(nested.group(1)!);
    }
  }
  return sections;
}

void main() {
  final sections = sectionsOf(File('pubspec.yaml').readAsStringSync());

  test('there is no runtime dependency', () {
    expect(sections['dependencies'] ?? const <String>[], isEmpty);
  });

  test('the development dependencies are lints and test', () {
    expect(sections['dev_dependencies'], unorderedEquals(['lints', 'test']));
  });

  test('no dependency is overridden', () {
    expect(sections.containsKey('dependency_overrides'), isFalse);
  });

  test('the parser of this test sees what it has to see', () {
    final parsed = sectionsOf('''
name: example
dependencies:
  http: ^1.0.0
  # a comment
  other:
    path: ../other
dev_dependencies: {test: any}
dependency_overrides:
  http: any # pinned for a test
''');
    expect(parsed['dependencies'], ['http', 'other']);
    expect(parsed['dev_dependencies'], ['{test: any}']);
    expect(parsed['dependency_overrides'], ['http']);
  });

  test('lib/ and bin/ import nothing but the SDK and this package', () {
    final packages = <String>{};
    for (final directory in ['lib', 'bin']) {
      if (!Directory(directory).existsSync()) continue;
      for (final file in Directory(directory).listSync(recursive: true)) {
        if (file is! File || !file.path.endsWith('.dart')) continue;
        for (final match in RegExp(
          r'''^\s*(?:import|export|part|if \([a-z._]+\))\s+'([^']+)''',
          multiLine: true,
        ).allMatches(file.readAsStringSync())) {
          final uri = match.group(1)!;
          if (uri.startsWith('package:')) {
            packages.add(uri.substring(0, uri.indexOf('/')));
          }
        }
      }
    }
    expect(packages.difference({'package:cnsa'}), isEmpty);
  });
}
