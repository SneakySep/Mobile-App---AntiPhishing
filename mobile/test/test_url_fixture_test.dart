import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:safelink_detection/safelink_detection.dart';

/// Guards `assets/test_urls.json` against engine drift.
///
/// The in-app picker pins an expected verdict per case and draws a red dot when
/// the engine disagrees. That is a useful signal for a human, but it is not a
/// test: nobody fails a build over a red dot. This file is the test. Every case
/// in the fixture is run through the real Dart engine, and any disagreement
/// fails the suite.
///
/// The backend pins the same inputs in `backend/tests/test_scoring.py`, so the
/// fixture sits between two suites and a weight change on either side breaks
/// one of them.
///
/// The fixture is read from disk rather than through `rootBundle` so the suite
/// needs no asset bundle and fails loudly if the file is moved or renamed.
void main() {
  late Map<String, dynamic> fixture;
  late List<Map<String, dynamic>> cases;

  setUpAll(() {
    final file = File('assets/test_urls.json');
    expect(
      file.existsSync(),
      isTrue,
      reason: 'assets/test_urls.json is missing; the in-app picker would be empty',
    );

    fixture = jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
    final groups = (fixture['groups'] as List?) ?? const [];
    cases = [
      for (final group in groups.whereType<Map<String, dynamic>>())
        for (final c in ((group['urls'] as List?) ?? const [])
            .whereType<Map<String, dynamic>>())
          {...c, '_group': group['id'] ?? ''},
    ];
  });

  test('fixture has cases and every case is well formed', () {
    expect(cases, isNotEmpty, reason: 'the picker would render nothing');

    for (final c in cases) {
      final label = c['label'] ?? '(unlabelled)';
      expect(c['url'], isA<String>(), reason: '$label has no url');
      expect((c['url'] as String).isNotEmpty, isTrue, reason: '$label has an empty url');
      expect(c['label'], isA<String>(), reason: 'a case in ${c['_group']} has no label');
      expect(
        c['expected'],
        isIn(const ['SAFE', 'SUSPICIOUS', 'DANGEROUS']),
        reason: '$label pins an unknown verdict: ${c['expected']}',
      );
      expect(
        c['note'],
        isA<String>(),
        reason: '$label has no note; the picker shows it to explain the case',
      );
    }
  });

  test('no duplicate urls across the fixture', () {
    final seen = <String, String>{};
    for (final c in cases) {
      final url = c['url'] as String;
      final label = c['label'] as String;
      expect(
        seen.containsKey(url),
        isFalse,
        reason: '"$label" repeats the url already used by "${seen[url]}"',
      );
      seen[url] = label;
    }
  });

  test('every case matches the engine verdict it pins', () {
    const engine = DetectionEngine();
    final failures = <String>[];

    for (final c in cases) {
      final url = c['url'] as String;
      final label = c['label'] as String;
      final expected = Verdict.fromWire(c['expected'] as String);

      // Message cases carry spaces and are scanned as text; bare URLs go
      // through scanUrl. This mirrors TestUrlCase.isMessage in the app.
      final result = url.contains(' ') ? engine.scanText(url) : engine.scanUrl(url);

      if (result.verdict != expected) {
        failures.add(
          '$label [${c['_group']}]\n'
          '  url:      $url\n'
          '  expected: ${expected.wire}\n'
          '  engine:   ${result.verdict.wire} (score ${result.score})\n'
          '  reasons:  ${result.reasons.join(', ')}',
        );
      }
    }

    expect(
      failures,
      isEmpty,
      reason: 'the engine disagrees with the fixture on ${failures.length} '
          'case(s):\n\n${failures.join('\n\n')}',
    );
  });

  test('message cases are scanned as text, url cases as urls', () {
    // A guard on the isMessage heuristic itself: if someone adds a message
    // without a space, it would silently be treated as a bare URL.
    for (final c in cases) {
      final url = c['url'] as String;
      final group = c['_group'];
      if (group == 'messages') {
        expect(
          url.contains(' '),
          isTrue,
          reason: 'message case "${c['label']}" has no space, so the picker '
              'would scan it as a bare URL',
        );
      } else {
        expect(
          url.contains(' '),
          isFalse,
          reason: 'url case "${c['label']}" contains a space, so the picker '
              'would scan it as a message',
        );
      }
    }
  });
}
