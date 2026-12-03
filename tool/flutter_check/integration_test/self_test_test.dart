import 'dart:io';

import 'package:cnsa_flutter_check/main.dart';
import 'package:cnsa_flutter_check/self_test.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('package:cnsa passes its self-test on this device', (
    tester,
  ) async {
    final results = runSelfTest();
    // ignore: avoid_print
    print(
      'CNSA-SELF-TEST platform: ${Platform.operatingSystem} '
      '${Platform.operatingSystemVersion}, Dart ${Platform.version}',
    );
    for (final result in results) {
      // ignore: avoid_print
      print(
        'CNSA-SELF-TEST ${result.passed ? 'PASS' : 'FAIL'} '
        '${result.name} (${result.detail})',
      );
    }
    expect(results, hasLength(25));
    expect(results.where((result) => !result.passed), isEmpty);

    await tester.pumpWidget(const SelfTestApp());
    expect(find.textContaining('all 25 checks passed'), findsOneWidget);
  });
}
