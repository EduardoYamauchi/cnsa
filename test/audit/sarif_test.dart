// The samples below name the algorithms the audit looks for.
// cnsa-audit: ignore-file

import 'dart:convert';

import 'package:cnsa/src/audit/rules.dart';
import 'package:cnsa/src/audit/sarif.dart';
import 'package:cnsa/src/audit/scanner.dart';
import 'package:test/test.dart';

void main() {
  group('sarifLog', () {
    final rules = [...cnsaAuditRules, ...cnsaDependencyRules];
    final findings = [
      ...scanSource('lib/legacy.dart', 'final d = md5.convert(b);\n'),
      ...scanSource('lib/my keys.dart', "\nconst alg = 'RS256';\n"),
    ];
    final log =
        jsonDecode(sarifLog(findings, rules: rules)) as Map<String, Object?>;
    final run = (log['runs']! as List).single as Map<String, Object?>;
    final driver =
        (run['tool']! as Map<String, Object?>)['driver']!
            as Map<String, Object?>;
    final results = (run['results']! as List).cast<Map<String, Object?>>();

    test('is a SARIF 2.1.0 log with one run', () {
      expect(log['version'], '2.1.0');
      expect(log[r'$schema'], contains('sarif-2.1.0'));
      expect(driver['name'], 'cnsa-audit');
    });

    test('lists every rule with its level, problem and advice', () {
      final listed = (driver['rules']! as List).cast<Map<String, Object?>>();
      expect(
        [for (final rule in listed) rule['id']],
        [for (final rule in rules) rule.id],
      );
      final md5 = listed.singleWhere((rule) => rule['id'] == 'md5');
      expect(md5['defaultConfiguration'], {'level': 'error'});
      expect(
        (md5['shortDescription']! as Map)['text'],
        cnsaAuditRules.first.problem,
      );
    });

    test('gives one result per finding, pointing to its rule', () {
      expect(results, hasLength(2));
      final first = results.first;
      expect(first['ruleId'], 'md5');
      expect(rules[first['ruleIndex']! as int].id, 'md5');
      expect(first['level'], 'error');
      final second = results.last;
      expect(second['ruleId'], 'jose');
      expect(second['level'], 'warning');
    });

    test('places a result by line and columns, with an escaped path', () {
      final location =
          ((results.last['locations']! as List).single
                  as Map<String, Object?>)['physicalLocation']!
              as Map<String, Object?>;
      expect(location['artifactLocation'], {'uri': 'lib/my%20keys.dart'});
      expect(location['region'], {
        'startLine': 2,
        'startColumn': 14,
        'endColumn': 19,
      });
    });

    test('gives an absolute path as a file URI', () {
      String uriOf(String path) {
        final finding = scanSource(path, 'final d = md5;').single;
        final log = jsonDecode(sarifLog([finding], rules: rules)) as Map;
        final run = (log['runs'] as List).single as Map;
        final result = (run['results'] as List).single as Map;
        final location = (result['locations'] as List).single as Map;
        final physical = location['physicalLocation'] as Map;
        return (physical['artifactLocation'] as Map)['uri'] as String;
      }

      expect(uriOf('/home/me/app/a b.dart'), 'file:///home/me/app/a%20b.dart');
      expect(uriOf(r'C:\src\a.dart'), 'file:///C:/src/a.dart');
      expect(uriOf(r'lib\a.dart'), 'lib/a.dart');
    });

    test('has no results for a clean project', () {
      final empty =
          jsonDecode(sarifLog(const [], rules: rules)) as Map<String, Object?>;
      final emptyRun = (empty['runs']! as List).single as Map;
      expect(emptyRun['results'], isEmpty);
    });
  });
}
