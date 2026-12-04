/// The scoring engine: turns structural facts into a verdict.
///
/// Weights and thresholds are identical to `backend/app/services/scoring.py`.
/// That is deliberate and load-bearing: the phone decides in ~2 ms whether to
/// warn the user, and the cloud decides whether to escalate. If they disagreed,
/// the app would warn on links the backend considers safe, or stay silent on
/// links the backend considers dangerous.
///
/// Two rules carried over from Phase 1, both learned from real defects:
///
///   * The allowlist is a floor, not a shield. When an independent critical
///     signal exists, the allowlist credit is dropped before summing. Otherwise
///     a +70 threat-intel hit and a -40 allowlist credit net to +30 and a
///     compromised official domain gets reported SAFE.
///
///   * Unresolvable is not an attack. The on-device engine cannot resolve DNS,
///     so it must not claim to know a domain is dead. It reports what it can
///     actually see.
library;

import 'brand_matcher.dart';
import 'models.dart';
import 'ph_intel_data.dart';

/// Score thresholds. Mirrors the backend settings.
const int suspiciousThreshold = 40;
const int dangerousThreshold = 70;

/// Path tokens that suggest credential harvesting.
const List<String> _keywordPathTokens = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'validate',
  'secure', 'security', 'account', 'update', 'confirm', 'unlock', 'reset',
  'password', 'otp', 'claim', 'reward', 'refund', 'billing', 'payment',
  'wallet', 'auth', 'session', 'recover', 'suspended',
];

/// Structural signals that need no network access.
List<Signal> scoreLexical(ParsedUrl parsed) {
  final signals = <Signal>[];

  if (parsed.isIpHost) {
    signals.add(const Signal(
      code: SignalCode.ipHost,
      weight: 35,
      reason: 'The link points to a raw IP address instead of a domain name.',
      severity: Severity.high,
    ));
  }

  if (parsed.isPunycode) {
    signals.add(const Signal(
      code: SignalCode.punycode,
      weight: 30,
      reason: 'The domain uses punycode encoding, a common homoglyph trick.',
      severity: Severity.high,
    ));
  }

  if (parsed.hasAtInAuthority) {
    signals.add(const Signal(
      code: SignalCode.atRedirect,
      weight: 30,
      reason: "The link hides its real destination behind an '@' symbol.",
      severity: Severity.high,
    ));
  }

  if (parsed.hasUserInfo && !parsed.hasAtInAuthority) {
    signals.add(const Signal(
      code: SignalCode.userinfo,
      weight: 20,
      reason: 'The link embeds credentials in the URL.',
    ));
  }

  if (kSuspiciousTlds.contains(parsed.suffix.toLowerCase())) {
    signals.add(Signal(
      code: SignalCode.suspiciousTld,
      weight: 22,
      reason: "The '.${parsed.suffix}' domain ending is heavily used for "
          'scam sites.',
    ));
  }

  if (parsed.subdomainDepth >= 3) {
    signals.add(Signal(
      code: SignalCode.excessSubdomains,
      weight: 18,
      reason: 'The link stacks ${parsed.subdomainDepth} subdomains to look '
          'official.',
    ));
  } else if (parsed.subdomainDepth == 2) {
    signals.add(const Signal(
      code: SignalCode.excessSubdomains,
      weight: 8,
      reason: 'The link uses an unusually deep subdomain chain.',
      severity: Severity.low,
    ));
  }

  if (parsed.urlLength > 120) {
    signals.add(Signal(
      code: SignalCode.longUrl,
      weight: 12,
      reason: 'The URL is unusually long (${parsed.urlLength} characters).',
      severity: Severity.low,
    ));
  }

  if (parsed.hyphenCount >= 3) {
    signals.add(const Signal(
      code: SignalCode.hyphenStuffed,
      weight: 12,
      reason: 'The domain is stuffed with hyphens to mimic an official name.',
      severity: Severity.low,
    ));
  }

  if (parsed.domainEntropy >= 3.6 && parsed.registrableDomain.isNotEmpty) {
    signals.add(const Signal(
      code: SignalCode.highEntropy,
      weight: 15,
      reason: 'The domain name looks randomly generated.',
    ));
  }

  if (parsed.digitRatio >= 0.25 && parsed.registrableDomain.isNotEmpty) {
    signals.add(const Signal(
      code: SignalCode.digitHeavy,
      weight: 12,
      reason: 'The domain mixes in many digits, typical of throwaway scam '
          'hosts.',
      severity: Severity.low,
    ));
  }

  if (parsed.port != null && parsed.port != 80 && parsed.port != 443) {
    signals.add(Signal(
      code: SignalCode.nonStandardPort,
      weight: 10,
      reason: 'The link uses an unusual port (${parsed.port}).',
      severity: Severity.low,
    ));
  }

  if (parsed.isShortener) {
    signals.add(const Signal(
      code: SignalCode.shortener,
      weight: 10,
      reason: 'The link is shortened, so its real destination is hidden.',
      severity: Severity.low,
    ));
  }

  final combined = '${parsed.path}?${parsed.query}'.toLowerCase();
  if (combined.contains('%25') || combined.contains('%2f%2f')) {
    signals.add(const Signal(
      code: SignalCode.encodedPayload,
      weight: 15,
      reason: 'The link contains double-encoded characters to hide its target.',
    ));
  }

  final pathHits =
      _keywordPathTokens.where(combined.contains).toList(growable: false);
  if (pathHits.length >= 2) {
    final sample = (pathHits.toList()..sort()).take(3).join(', ');
    signals.add(Signal(
      code: SignalCode.keywordPath,
      weight: 10,
      reason: 'The link path uses credential-harvesting words ($sample).',
      severity: Severity.low,
    ));
  }

  return signals;
}

/// Allowlist and brand-impersonation signals.
List<Signal> scoreBrand(ParsedUrl parsed) {
  final signals = <Signal>[];

  final entry = allowlistEntryFor(parsed.host);
  if (entry != null) {
    signals.add(Signal(
      code: SignalCode.allowlisted,
      weight: -40,
      reason: 'Verified official domain of ${entry.institution}.',
      severity: Severity.info,
      category: SignalCategory.brand,
    ));
    return signals;
  }

  final label = parsed.registrableDomain.contains('.')
      ? parsed.registrableDomain.split('.').first
      : parsed.registrableDomain;

  final squatted = label.isEmpty ? null : looksLikeBrand(label);
  if (squatted != null) {
    signals.add(Signal(
      code: SignalCode.brandImpersonation,
      weight: 50,
      reason: "The domain imitates '${squatted.toUpperCase()}' but is not its "
          'official site.',
      severity: Severity.critical,
      category: SignalCategory.brand,
      brand: squatted,
    ));
  } else if (parsed.subdomain.isNotEmpty) {
    // gcash.com.verify-login.xyz — brand name-dropped in the subdomain of a
    // domain the brand does not own.
    final subHits = brandsIn(parsed.subdomain);
    if (subHits.isNotEmpty) {
      final first = (subHits.toList()..sort()).first;
      signals.add(Signal(
        code: SignalCode.brandInSubdomain,
        weight: 40,
        reason: "The subdomain name-drops '${first.toUpperCase()}' on a domain "
            'it does not own.',
        severity: Severity.critical,
        category: SignalCategory.brand,
        brand: first,
      ));
    }
  }

  final pathHits = brandsIn(parsed.path);
  if (pathHits.isNotEmpty && squatted == null) {
    final first = (pathHits.toList()..sort()).first;
    signals.add(Signal(
      code: SignalCode.brandInPath,
      weight: 12,
      reason: "The link path references '${first.toUpperCase()}'.",
      severity: Severity.low,
      category: SignalCategory.brand,
      brand: first,
    ));
  }

  return signals;
}

/// Message-level urgency. Only counts when a non-allowlisted link is present.
List<Signal> scoreContext({
  required List<String> urgencyHits,
  required bool hasNonAllowlistedUrl,
  required bool taglish,
}) {
  if (urgencyHits.isEmpty || !hasNonAllowlistedUrl) return const [];

  final weight = taglish ? 18 : 12;
  final code = taglish ? SignalCode.urgencyTaglish : SignalCode.urgencyContext;
  final sample = urgencyHits.take(3).map((h) => '"$h"').join(', ');

  return [
    Signal(
      code: code,
      weight: weight,
      reason: 'The message pressures you to act ($sample).',
      category: SignalCategory.context,
    ),
  ];
}

/// Map a score to a verdict.
Verdict verdictFor(int score) {
  if (score >= dangerousThreshold) return Verdict.dangerous;
  if (score >= suspiciousThreshold) return Verdict.suspicious;
  return Verdict.safe;
}

/// Sum weights, clamp to 0-100, derive the verdict.
ScoreBreakdown combine(
  List<Signal> signals, {
  String? allowlistedInstitution,
  String? brandImpersonated,
}) {
  final independentCritical = signals.any(
    (s) =>
        s.severity == Severity.critical &&
        (s.category == SignalCategory.intel ||
            s.category == SignalCategory.infrastructure),
  );

  // Drop the allowlist credit when a confirmed threat contradicts it. A
  // compromised official domain is a real scenario and the allowlist must not
  // be able to arithmetically cancel it out.
  final effective = (allowlistedInstitution != null && independentCritical)
      ? signals.where((s) => s.code != SignalCode.allowlisted).toList()
      : signals;

  var score = effective.fold<int>(0, (sum, s) => sum + s.weight);
  if (score < 0) score = 0;
  if (score > 100) score = 100;

  if (allowlistedInstitution != null && !independentCritical && score > 15) {
    score = 15;
  }

  final ordered = List<Signal>.from(signals)
    ..sort((a, b) {
      final byWeight = b.weight.abs().compareTo(a.weight.abs());
      return byWeight != 0 ? byWeight : a.code.compareTo(b.code);
    });

  return ScoreBreakdown(
    score: score,
    verdict: verdictFor(score),
    signals: List.unmodifiable(ordered),
    allowlistedInstitution: allowlistedInstitution,
    brandImpersonated: brandImpersonated,
  );
}
