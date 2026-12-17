import 'package:flutter_test/flutter_test.dart';
import 'package:safelink_detection/safelink_detection.dart';
import 'package:safelink_ph/features/scan/verdict_merge.dart';

/// One rule, one place: the worse verdict wins. A softer cloud answer must never
/// silence a warning the phone already earned.
void main() {
  group('worstVerdict', () {
    test('picks the more severe verdict', () {
      expect(worstVerdict(Verdict.safe, Verdict.dangerous), Verdict.dangerous);
      expect(worstVerdict(Verdict.dangerous, Verdict.safe), Verdict.dangerous);
      expect(worstVerdict(Verdict.suspicious, Verdict.safe), Verdict.suspicious);
    });

    test('keeps the verdict when both agree', () {
      expect(worstVerdict(Verdict.suspicious, Verdict.suspicious),
          Verdict.suspicious);
    });
  });

  group('worstScore', () {
    test('keeps the higher score', () {
      expect(worstScore(20, 80), 80);
      expect(worstScore(80, 20), 80);
    });
  });

  group('mergeReasons', () {
    test('keeps order and drops duplicates', () {
      expect(
        mergeReasons(['cloud a', 'shared'], ['local b', 'shared']),
        ['cloud a', 'shared', 'local b'],
      );
    });

    test('handles empty lists', () {
      expect(mergeReasons(const [], const ['x']), ['x']);
      expect(mergeReasons(const [], const []), isEmpty);
    });
  });

  group('registrableDomainOf', () {
    test('returns the registrable domain', () {
      expect(registrableDomainOf('https://www.gcash.com/login'), 'gcash.com');
    });

    test('returns empty for an unparsable URL instead of throwing', () {
      expect(registrableDomainOf('javascript:alert(1)'), '');
    });
  });
}
