/// Loads the manual test-URL fixture bundled with the app.
///
/// This exists so the UI can be exercised on a device without retyping links.
/// It is developer tooling: the fixture is an asset, not user data, and nothing
/// here touches the network or the scan history on its own.
library;

import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:safelink_detection/safelink_detection.dart';

/// One test case from `assets/test_urls.json`.
class TestUrlCase {
  const TestUrlCase({
    required this.url,
    required this.label,
    required this.note,
    required this.expected,
    required this.groupId,
    required this.groupLabel,
  });

  /// The string to feed the engine. For message cases this is a full message
  /// body, not a bare URL.
  final String url;

  final String label;
  final String note;

  /// The verdict the fixture asserts. Used to flag drift in the UI.
  final Verdict expected;

  final String groupId;
  final String groupLabel;

  /// True when this case is a message body rather than a single URL.
  bool get isMessage => url.contains(' ');

  /// True when the engine disagrees with the fixture.
  bool disagreesWith(DetectionEngine engine) {
    final result = isMessage ? engine.scanText(url) : engine.scanUrl(url);
    return result.verdict != expected;
  }
}

/// A named group of test cases.
class TestUrlGroup {
  const TestUrlGroup({
    required this.id,
    required this.label,
    required this.cases,
  });

  final String id;
  final String label;
  final List<TestUrlCase> cases;
}

/// Reads the bundled fixture. Returns an empty list if the asset is missing, so
/// a release build without the fixture degrades to no picker rather than a
/// crash.
Future<List<TestUrlGroup>> loadTestUrlGroups() async {
  try {
    final raw = await rootBundle.loadString('assets/test_urls.json');
    final decoded = jsonDecode(raw) as Map<String, dynamic>;
    final groups = (decoded['groups'] as List?) ?? const [];

    return groups.whereType<Map<String, dynamic>>().map((group) {
      final id = group['id'] as String? ?? '';
      final label = group['label'] as String? ?? id;
      final cases = (group['urls'] as List?) ?? const [];

      return TestUrlGroup(
        id: id,
        label: label,
        cases: cases.whereType<Map<String, dynamic>>().map((c) {
          return TestUrlCase(
            url: c['url'] as String? ?? '',
            label: c['label'] as String? ?? '',
            note: c['note'] as String? ?? '',
            expected: Verdict.fromWire(c['expected'] as String? ?? 'SAFE'),
            groupId: id,
            groupLabel: label,
          );
        }).where((c) => c.url.isNotEmpty).toList(growable: false),
      );
    }).where((g) => g.cases.isNotEmpty).toList(growable: false);
  } on Object {
    return const [];
  }
}
