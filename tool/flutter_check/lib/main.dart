import 'package:flutter/material.dart';

import 'self_test.dart';

void main() => runApp(const SelfTestApp());

/// Shows the result of the self-test of package:cnsa.
class SelfTestApp extends StatelessWidget {
  /// Creates the app.
  const SelfTestApp({super.key});

  @override
  Widget build(BuildContext context) {
    final results = runSelfTest();
    final failures = results.where((result) => !result.passed).length;
    return MaterialApp(
      title: 'cnsa self-test',
      home: Scaffold(
        appBar: AppBar(
          title: Text(
            failures == 0
                ? 'cnsa: all ${results.length} checks passed'
                : 'cnsa: $failures of ${results.length} checks failed',
          ),
        ),
        body: ListView(
          children: [
            for (final result in results)
              ListTile(
                dense: true,
                leading: Icon(
                  result.passed ? Icons.check_circle : Icons.error,
                  color: result.passed ? Colors.green : Colors.red,
                ),
                title: Text(result.name),
                subtitle: Text(result.detail),
              ),
          ],
        ),
      ),
    );
  }
}
