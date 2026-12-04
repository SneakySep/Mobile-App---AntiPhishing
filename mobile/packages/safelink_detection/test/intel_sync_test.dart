import 'dart:convert';
import 'dart:io';

import 'package:safelink_detection/safelink_detection.dart';
import 'package:test/test.dart';

/// Guards against the generated Dart intel file drifting from the shared JSON.
///
/// If someone edits `shared/ph_intel.json` and forgets to run
/// `python scripts/sync_intel.py`, the phone and the cloud would disagree about
/// which domains are official. This test fails instead.
void main() {
  final jsonFile = File('../../../shared/ph_intel.json');

  test('shared/ph_intel.json exists', () {
    expect(jsonFile.existsSync(), isTrue,
        reason: 'expected at ${jsonFile.absolute.path}');
  });

  group('generated intel matches the shared JSON', () {
    late Map<String, dynamic> source;

    setUpAll(() {
      source = jsonDecode(jsonFile.readAsStringSync()) as Map<String, dynamic>;
    });

    test('version matches', () {
      expect(kIntelVersion, source['version']);
    });

    test('allowlist domain set matches exactly', () {
      final jsonDomains = (source['allowlist'] as List)
          .map((e) => (e as Map)['domain'] as String)
          .toSet();
      final dartDomains = kAllowlist.map((e) => e.domain).toSet();
      expect(dartDomains, equals(jsonDomains),
          reason: 'run: python scripts/sync_intel.py');
    });

    test('brand tokens match exactly', () {
      final jsonBrands =
          (source['brand_tokens'] as List).map((e) => e as String).toSet();
      expect(kBrandTokens.toSet(), equals(jsonBrands),
          reason: 'run: python scripts/sync_intel.py');
    });

    test('shorteners match exactly', () {
      final jsonShorteners =
          (source['shorteners'] as List).map((e) => e as String).toSet();
      expect(kShorteners.toSet(), equals(jsonShorteners),
          reason: 'run: python scripts/sync_intel.py');
    });

    test('suspicious TLDs match exactly', () {
      final jsonTlds = (source['suspicious_tlds'] as List)
          .map((e) => (e as String).replaceFirst('.', ''))
          .toSet();
      expect(kSuspiciousTlds.toSet(), equals(jsonTlds),
          reason: 'run: python scripts/sync_intel.py');
    });

    test('urgency triggers match exactly', () {
      final jsonUrgency = source['urgency_triggers'] as Map<String, dynamic>;
      expect(kUrgencyTriggers.keys.toSet(), equals(jsonUrgency.keys.toSet()));
      for (final lang in jsonUrgency.keys) {
        final jsonPhrases =
            (jsonUrgency[lang] as List).map((e) => e as String).toSet();
        expect(kUrgencyTriggers[lang]!.toSet(), equals(jsonPhrases),
            reason: 'language $lang drifted');
      }
    });

    test('NTC hotline matches', () {
      final ntc = source['ntc_report'] as Map<String, dynamic>;
      expect(kNtcHotline, ntc['hotline']);
    });
  });

  group('allowlist integrity', () {
    test('every allowlist domain is a plausible registrable domain', () {
      for (final entry in kAllowlist) {
        expect(entry.domain, contains('.'),
            reason: '${entry.domain} is not a domain');
        expect(entry.domain, isNot(startsWith('www.')),
            reason: '${entry.domain} should be a bare registrable domain');
        expect(entry.domain, entry.domain.toLowerCase(),
            reason: '${entry.domain} must be lowercase');
      }
    });

    test('no allowlist domain is a publicly registrable suffix', () {
      // 'com.ph' or 'ph' must never be allowlisted: every domain under them
      // would inherit trust. 'gov.ph' is different — registration under it is
      // government-controlled, so trusting it is correct and intended.
      const openSuffixes = {'com.ph', 'net.ph', 'org.ph', 'ph', 'com'};
      for (final entry in kAllowlist) {
        expect(openSuffixes.contains(entry.domain), isFalse,
            reason: '${entry.domain} is openly registrable and must not be '
                'allowlisted');
      }
    });

    test('allowlist entries have an institution name', () {
      for (final entry in kAllowlist) {
        expect(entry.institution.trim(), isNotEmpty);
      }
    });
  });
}
