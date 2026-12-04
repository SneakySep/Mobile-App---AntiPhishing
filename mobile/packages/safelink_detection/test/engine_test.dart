import 'package:safelink_detection/safelink_detection.dart';
import 'package:test/test.dart';

/// End-to-end engine tests using real Philippine smishing patterns.
void main() {
  const engine = DetectionEngine();

  group('allowlisted official domains', () {
    const official = [
      'https://gcash.com/login',
      'https://www.gcash.com/login',
      'https://accounts.gcash.com/verify',
      'https://bdo.com.ph/online-banking',
      'https://www.bpi.com.ph/',
      'https://sss.gov.ph/member',
      'https://www.philhealth.gov.ph/',
      'https://lto.gov.ph/license',
      'https://jtexpress.ph/track',
      'https://lbcx.ph/track',
      'https://unionbankph.com/',
      'https://metrobank.com.ph/',
      'https://landbank.com/',
      'https://bir.gov.ph/',
    ];

    for (final url in official) {
      test('$url is SAFE', () {
        final result = engine.scanUrl(url);
        expect(result.verdict, Verdict.safe,
            reason: 'scored ${result.score}: ${result.reasons}');
        expect(result.breakdown.allowlistedInstitution, isNotNull);
      });
    }
  });

  group('allowlist bypass attempts', () {
    const attacks = [
      'https://gcash.com.verify-login.xyz/account',
      'https://gcash.com.security-check.top/login',
      'https://bdo.com.ph.secure-verify.click/',
      'https://sss-gov-ph.xyz/claim',
      'https://www.gcash.com.ph.evil.xyz/login',
    ];

    for (final url in attacks) {
      test('$url is not SAFE', () {
        final result = engine.scanUrl(url);
        expect(result.verdict, isNot(Verdict.safe),
            reason: 'scored ${result.score}: ${result.reasons}');
        expect(result.score, greaterThanOrEqualTo(40));
      });
    }

    test('gcash.com.evil.xyz does not inherit gcash trust', () {
      final parsed = parseUrl('https://gcash.com.evil.xyz/login');
      expect(parsed.registrableDomain, 'evil.xyz');
      expect(allowlistEntryFor(parsed.registrableDomain), isNull);
    });
  });

  group('brand impersonation', () {
    const cases = {
      'https://gcash-verify.xyz/login': 'gcash',
      'https://gc4sh-login.top/': 'gcash',
      'https://gcashh.com.ph/': 'gcash',
      'https://mayaph-login.xyz/': 'maya',
      'https://bdo-secure.click/': 'bdo',
      'https://bpi-verify.online/': 'bpi',
      'https://sss-claim.icu/': 'sss',
      'https://pagibig-loan.top/': 'pagibig',
      'https://lbc-tracking.xyz/': 'lbc',
      'https://jnt-delivery.click/': 'jnt',
      'https://philpost-parcel.top/': 'philpost',
    };

    cases.forEach((url, brand) {
      test('$url flags $brand', () {
        final result = engine.scanUrl(url);
        expect(
          result.breakdown.hasCode(SignalCode.brandImpersonation) ||
              result.breakdown.hasCode(SignalCode.brandInSubdomain),
          isTrue,
          reason: 'missed brand signal: ${result.breakdown.signalCodes}',
        );
        expect(result.verdict, isNot(Verdict.safe));
      });
    });

    test('typosquat single edit is caught', () {
      expect(engine.scanUrl('https://gcsh-login.xyz/').verdict,
          isNot(Verdict.safe));
    });

    test('legitimate unrelated domain is not flagged', () {
      final result = engine.scanUrl('https://jollibee.com.ph/stores');
      expect(result.breakdown.hasCode(SignalCode.brandImpersonation), isFalse);
    });
  });

  group('lexical signals', () {
    test('ip host scores high', () {
      final r = engine.scanUrl('http://203.177.42.10/login');
      expect(r.breakdown.hasCode(SignalCode.ipHost), isTrue);
      expect(r.score, greaterThanOrEqualTo(35));
    });

    test('punycode flagged', () {
      expect(engine.scanUrl('https://xn--gcsh-9qa.com/login')
          .breakdown.hasCode(SignalCode.punycode), isTrue);
    });

    test('suspicious tld flagged', () {
      expect(engine.scanUrl('https://randomshop.xyz/')
          .breakdown.hasCode(SignalCode.suspiciousTld), isTrue);
    });

    test('at-symbol redirect flagged', () {
      expect(engine.scanUrl('https://gcash.com@evil-host.top/login')
          .breakdown.hasCode(SignalCode.atRedirect), isTrue);
    });

    test('excess subdomains flagged', () {
      expect(engine.scanUrl('https://a.b.c.d.example.com/x')
          .breakdown.hasCode(SignalCode.excessSubdomains), isTrue);
    });

    test('shortener flagged', () {
      expect(engine.scanUrl('https://bit.ly/3xYzAbC')
          .breakdown.hasCode(SignalCode.shortener), isTrue);
    });

    test('clean unknown domain is safe', () {
      expect(engine.scanUrl('https://someblog.wordpress.com/post').verdict,
          Verdict.safe);
    });
  });

  group('urgency context', () {
    test('taglish urgency boosts a suspicious link', () {
      final r = engine.scanText(
        'Na-suspend po ang GCash account ninyo. Mag-verify na dito: '
        'https://gcash-verify.xyz/login',
      );
      expect(r.isTaglish, isTrue);
      expect(r.breakdown.hasCode(SignalCode.urgencyTaglish), isTrue);
      expect(r.verdict, Verdict.dangerous);
    });

    test('english urgency boosts a suspicious link', () {
      final r = engine.scanText(
        'Delivery failed. Pay the redelivery fee at https://parcel-track.xyz/pay',
      );
      expect(r.breakdown.hasCode(SignalCode.urgencyContext), isTrue);
    });

    test('urgency on an allowlisted domain is ignored', () {
      final r = engine.scanText(
        'Claim your reward at https://gcash.com/promos',
      );
      expect(r.breakdown.hasCode(SignalCode.urgencyContext), isFalse);
      expect(r.breakdown.hasCode(SignalCode.urgencyTaglish), isFalse);
      expect(r.verdict, Verdict.safe);
    });

    test('message with no url yields no verdict', () {
      final r = engine.scanText('Kumain ka na ba?');
      expect(r.primaryUrl, isNull);
      expect(r.verdict, Verdict.safe);
    });
  });

  group('allowlist is a floor, not a shield', () {
    test('allowlist credit cannot cancel a critical threat', () {
      // Simulate a compromised official domain: allowlist credit present, plus
      // a critical intel signal. The credit must be dropped before summing.
      final signals = <Signal>[
        const Signal(
          code: SignalCode.allowlisted,
          weight: -40,
          reason: 'Verified official domain of GCash.',
          severity: Severity.info,
          category: SignalCategory.brand,
        ),
        const Signal(
          code: 'SAFE_BROWSING_HIT',
          weight: 70,
          reason: 'Google Safe Browsing flags this link.',
          severity: Severity.critical,
          category: SignalCategory.intel,
        ),
      ];
      final result = combine(signals, allowlistedInstitution: 'GCash');
      expect(result.verdict, Verdict.dangerous);
      expect(result.score, greaterThanOrEqualTo(70));
    });

    test('clean allowlisted domain stays safe', () {
      final signals = <Signal>[
        const Signal(
          code: SignalCode.allowlisted,
          weight: -40,
          reason: 'Verified official domain of GCash.',
          severity: Severity.info,
          category: SignalCategory.brand,
        ),
      ];
      final result = combine(signals, allowlistedInstitution: 'GCash');
      expect(result.verdict, Verdict.safe);
      expect(result.score, 0);
    });
  });

  group('verdict thresholds', () {
    test('boundaries match the backend', () {
      expect(verdictFor(0), Verdict.safe);
      expect(verdictFor(39), Verdict.safe);
      expect(verdictFor(40), Verdict.suspicious);
      expect(verdictFor(69), Verdict.suspicious);
      expect(verdictFor(70), Verdict.dangerous);
      expect(verdictFor(100), Verdict.dangerous);
    });

    test('score is clamped', () {
      final result = combine([
        const Signal(
          code: 'X',
          weight: 500,
          reason: 'over',
          severity: Severity.critical,
          category: SignalCategory.intel,
        ),
      ]);
      expect(result.score, 100);
    });

    test('negative score is clamped to zero', () {
      final result = combine([
        const Signal(
          code: 'Y',
          weight: -500,
          reason: 'under',
          severity: Severity.info,
          category: SignalCategory.brand,
        ),
      ]);
      expect(result.score, 0);
    });
  });

  group('real-world PH smishing messages', () {
    test('gcash suspension scam', () {
      final r = engine.scanText(
        'GCash Advisory: Na-suspend na po ang inyong account dahil sa '
        'hindi awtorisadong login. Mag-verify na po dito para maibalik: '
        'https://gcash-account-verify.xyz/login',
      );
      expect(r.verdict, Verdict.dangerous);
      expect(r.score, greaterThanOrEqualTo(70));
      expect(r.primaryUrl, contains('gcash-account-verify.xyz'));
    });

    test('jnt redelivery scam', () {
      final r = engine.scanText(
        'J&T Express: Your parcel delivery failed. Pay the redelivery fee of '
        'PHP 50 within 24 hours: https://jnt-redelivery.top/pay',
      );
      expect(r.verdict, Verdict.dangerous);
    });

    test('sss loan scam', () {
      final r = engine.scanText(
        'SSS: Your loan of PHP 20,000 is approved. Claim your reward now: '
        'https://sss-loan-approve.click/claim',
      );
      expect(r.verdict, Verdict.dangerous);
    });

    test('legit gcash promo stays safe', () {
      final r = engine.scanText(
        'GCash: Claim your reward points before they expire! '
        'Visit https://gcash.com/promos to see your offers.',
      );
      expect(r.verdict, Verdict.safe);
    });

    test('legit bdo notification stays safe', () {
      final r = engine.scanText(
        'BDO: Your account has been credited. Log in at '
        'https://www.bdo.com.ph/online-banking to view your balance.',
      );
      expect(r.verdict, Verdict.safe);
    });

    test('shortener escalates to cloud even when locally safe', () {
      final r = engine.scanText('Check this out: https://bit.ly/3xYzAbC');
      expect(r.shouldEscalateToCloud, isTrue);
    });

    test('allowlisted link does not escalate', () {
      final r = engine.scanUrl('https://gcash.com/login');
      expect(r.shouldEscalateToCloud, isFalse);
    });
  });

  group('performance', () {
    test('scans a message in under 20ms', () {
      final r = engine.scanText(
        'Na-suspend po ang account ninyo. Mag-verify na dito: '
        'https://gcash-verify.xyz/login',
      );
      // Generous bound: the requirement is single-digit milliseconds, but CI
      // machines are noisy. Anything near this bound is a real regression.
      expect(r.elapsedMicros, lessThan(20000),
          reason: 'took ${r.elapsedMicros}us');
    });

    test('scans 100 messages quickly', () {
      final sw = Stopwatch()..start();
      for (var i = 0; i < 100; i++) {
        engine.scanText(
          'Delivery failed. Verify at https://jnt-redelivery.top/pay?id=$i',
        );
      }
      sw.stop();
      expect(sw.elapsedMilliseconds, lessThan(2000),
          reason: '100 scans took ${sw.elapsedMilliseconds}ms');
    });
  });
}
