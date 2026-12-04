import 'dart:convert';
import 'dart:io';

import 'package:safelink_detection/safelink_detection.dart';
import 'package:test/test.dart';

/// Guards the manual test-URL fixture against engine drift.
///
/// The fixture in `assets/test_urls.json` is what a human taps through on a
/// device. If a weight changes and a pinned case no longer matches, this fails
/// here rather than quietly misleading whoever is testing the UI.
void main() {
  const engine = DetectionEngine();

  // Relative to the package root, where `dart test` runs.
  final fixtureFile = File('../../assets/test_urls.json');

  late List<Map<String, dynamic>> cases;

  setUpAll(() {
    final raw = fixtureFile.readAsStringSync();
    final decoded = jsonDecode(raw) as Map<String, dynamic>;
    final groups = (decoded['groups'] as List).cast<Map<String, dynamic>>();

    cases = [
      for (final group in groups)
        for (final c in (group['urls'] as List).cast<Map<String, dynamic>>())
          {...c, '_group': group['id']},
    ];
  });

  test('fixture exists and is non-empty', () {
    expect(fixtureFile.existsSync(), isTrue,
        reason: 'assets/test_urls.json is missing');
    expect(cases, isNotEmpty);
  });

  test('every case declares a valid expected verdict', () {
    for (final c in cases) {
      expect(
        () => Verdict.fromWire(c['expected'] as String),
        returnsNormally,
        reason: '${c['label']} has a bad expected verdict',
      );
    }
  });

  test('every case matches the engine', () {
    for (final c in cases) {
      final input = c['url'] as String;
      final expected = Verdict.fromWire(c['expected'] as String);
      final isMessage = input.contains(' ');

      final result = isMessage ? engine.scanText(input) : engine.scanUrl(input);

      expect(
        result.verdict,
        expected,
        reason: '${c['label']} (${c['_group']}) scored ${result.score} '
            'with ${result.reasons}',
      );
    }
  });

  test('the YouTube case is pinned SAFE with no signals', () {
    final c = cases.firstWhere(
      (c) => (c['url'] as String).contains('youtube.com/watch'),
      orElse: () => throw StateError('YouTube case missing from fixture'),
    );

    final result = engine.scanUrl(c['url'] as String);
    expect(result.verdict, Verdict.safe);
    expect(result.score, 0);
    expect(result.breakdown.signals, isEmpty);
    expect(result.shouldEscalateToCloud, isFalse);
  });
}
