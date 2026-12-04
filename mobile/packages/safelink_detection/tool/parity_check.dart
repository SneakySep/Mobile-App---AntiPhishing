// ignore_for_file: avoid_print
//
/// Cross-engine parity harness.
///
/// The Dart engine and the Python backend must reach the same verdict on the
/// same input. If they drift, a link can be SAFE on the phone and DANGEROUS in
/// the cloud — worse than either engine alone, because the user is told two
/// different things about the same link.
///
/// This test does not compare against the backend directly (that would need a
/// running server). Instead it pins the expected verdict for a corpus of real
/// Philippine patterns. The backend has an equivalent corpus in
/// `backend/tests/test_scoring.py`. Change a weight on one side and one of the
/// two suites fails.
///
/// Run with:
///   dart run tool/parity_check.dart
library;

import 'package:safelink_detection/safelink_detection.dart';

/// (input, expected verdict, expected minimum score, note)
const List<(String, Verdict, int, String)> corpus = [
  // Official domains must be SAFE.
  ('https://gcash.com/login', Verdict.safe, 0, 'official GCash'),
  ('https://www.bdo.com.ph/online-banking', Verdict.safe, 0, 'official BDO'),
  ('https://sss.gov.ph/member', Verdict.safe, 0, 'official SSS'),
  ('https://www.philhealth.gov.ph/', Verdict.safe, 0, 'official PhilHealth'),
  ('https://lto.gov.ph/license', Verdict.safe, 0, 'official LTO'),
  ('https://bir.gov.ph/', Verdict.safe, 0, 'official BIR'),
  ('https://jtexpress.ph/track', Verdict.safe, 0, 'official J&T'),
  ('https://lbcx.ph/track', Verdict.safe, 0, 'official LBC'),

  // Allowlist bypass attempts must not be SAFE.
  ('https://gcash.com.verify-login.xyz/account', Verdict.dangerous, 70,
      'brand in subdomain of foreign domain'),
  ('https://bdo.com.ph.secure-verify.click/', Verdict.dangerous, 70,
      'brand in subdomain, .click'),
  ('https://sss-gov-ph.xyz/claim', Verdict.dangerous, 70, 'hyphenated gov squat'),

  // Brand impersonation must be DANGEROUS.
  ('https://gcash-verify.xyz/login', Verdict.dangerous, 70, 'gcash squat'),
  ('https://gc4sh-login.top/', Verdict.dangerous, 70, 'leetspeak gcash'),
  ('https://bdo-secure.click/', Verdict.dangerous, 70, 'bdo squat'),
  ('https://sss-claim.icu/', Verdict.dangerous, 70, 'sss squat'),
  ('https://jnt-redelivery.top/pay', Verdict.dangerous, 70, 'jnt squat'),
  ('https://lbc-tracking.xyz/', Verdict.dangerous, 70, 'lbc squat'),
  ('https://philpost-parcel.top/', Verdict.dangerous, 70, 'philpost squat'),
  ('https://pagibig-loan.top/', Verdict.dangerous, 70, 'pagibig squat'),

  // Obfuscation must be at least SUSPICIOUS.
  ('https://xn--gcsh-9qa.com/login', Verdict.dangerous, 70, 'punycode'),
  ('https://gcash.com@evil-host.top/login', Verdict.suspicious, 50,
      '@ redirect; host is unknown, so escalate rather than condemn'),
  ('http://203.177.42.10/login', Verdict.suspicious, 35, 'raw IP host'),

  // Shorteners: locally low-risk, but must escalate.
  ('https://bit.ly/3xYzAbC', Verdict.safe, 0, 'shortener, escalates to cloud'),

  // Clean unknown domains must be SAFE.
  ('https://someblog.wordpress.com/post', Verdict.safe, 0, 'clean blog'),
  ('https://jollibee.com.ph/stores', Verdict.safe, 0, 'clean PH brand'),

  // Large clean platforms: long query strings and tracking params must not
  // accumulate into a false positive. A YouTube watch URL carries `v`, `list`
  // and `index` and is still an ordinary link.
  ('https://www.youtube.com/watch?v=m8Our96BbVY&list=WL&index=1', Verdict.safe,
      0, 'clean platform, multi-param query'),
];

void main() {
  const engine = DetectionEngine();
  var failures = 0;

  print('${'INPUT'.padRight(46)} ${'EXPECTED'.padRight(12)} '
      '${'ACTUAL'.padRight(12)} SCORE  RESULT');
  print('-' * 100);

  for (final (input, expected, minScore, note) in corpus) {
    final result = engine.scanUrl(input);
    final verdictOk = result.verdict == expected;
    final scoreOk = result.score >= minScore;
    final ok = verdictOk && scoreOk;

    if (!ok) failures++;

    print('${input.padRight(46)} ${expected.wire.padRight(12)} '
        '${result.verdict.wire.padRight(12)} ${result.score.toString().padLeft(5)}  '
        '${ok ? 'ok' : 'FAIL'}  $note');
    if (!ok) {
      print('    expected score >= $minScore, got ${result.score}');
      for (final reason in result.reasons.take(4)) {
        print('    - $reason');
      }
    }
  }

  print('-' * 100);
  if (failures == 0) {
    print('parity: ${corpus.length}/${corpus.length} cases match');
  } else {
    print('parity: $failures/${corpus.length} cases FAILED');
  }
}
