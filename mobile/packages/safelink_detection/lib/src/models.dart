/// Core value types for the detection engine.
///
/// Signal codes mirror `backend/app/services/scoring.py` exactly. That is a hard
/// requirement, not a convention: the mobile app maps codes to localised
/// strings, and the backend accepts on-device codes for corroboration. A code
/// that exists on one side and not the other is a silent disagreement between
/// two engines that are supposed to reach the same verdict.
library;

/// Final risk classification.
enum Verdict {
  safe('SAFE'),
  suspicious('SUSPICIOUS'),
  dangerous('DANGEROUS');

  const Verdict(this.wire);

  /// The string used on the wire and in the database.
  final String wire;

  static Verdict fromWire(String value) => switch (value) {
        'SAFE' => Verdict.safe,
        'SUSPICIOUS' => Verdict.suspicious,
        'DANGEROUS' => Verdict.dangerous,
        _ => Verdict.safe,
      };
}

/// How alarming an individual signal is. Drives UI colour and ordering.
enum Severity {
  info('info'),
  low('low'),
  medium('medium'),
  high('high'),
  critical('critical');

  const Severity(this.wire);

  final String wire;

  static Severity fromWire(String value) => switch (value) {
        'info' => Severity.info,
        'low' => Severity.low,
        'high' => Severity.high,
        'critical' => Severity.critical,
        _ => Severity.medium,
      };
}

/// Signal categories, used to decide whether a signal can override the
/// allowlist. Only [intel] and [infrastructure] can.
enum SignalCategory {
  lexical('lexical'),
  brand('brand'),
  infrastructure('infrastructure'),
  redirect('redirect'),
  intel('intel'),
  context('context');

  const SignalCategory(this.wire);

  final String wire;

  static SignalCategory fromWire(String value) => switch (value) {
        'brand' => SignalCategory.brand,
        'infrastructure' => SignalCategory.infrastructure,
        'redirect' => SignalCategory.redirect,
        'intel' => SignalCategory.intel,
        'context' => SignalCategory.context,
        _ => SignalCategory.lexical,
      };
}

/// Signal codes. Must stay in sync with the Python backend.
abstract final class SignalCode {
  // Lexical / structural
  static const ipHost = 'IP_HOST';
  static const punycode = 'PUNYCODE';
  static const atRedirect = 'AT_REDIRECT';
  static const userinfo = 'USERINFO';
  static const suspiciousTld = 'SUSPICIOUS_TLD';
  static const excessSubdomains = 'EXCESS_SUBDOMAINS';
  static const longUrl = 'LONG_URL';
  static const hyphenStuffed = 'HYPHEN_STUFFED';
  static const highEntropy = 'HIGH_ENTROPY';
  static const digitHeavy = 'DIGIT_HEAVY';
  static const nonStandardPort = 'NON_STANDARD_PORT';
  static const shortener = 'SHORTENER';
  static const encodedPayload = 'ENCODED_PAYLOAD';
  static const keywordPath = 'KEYWORD_PATH';

  // Brand / allowlist
  static const allowlisted = 'ALLOWLISTED';
  static const brandImpersonation = 'BRAND_IMPERSONATION';
  static const brandInSubdomain = 'BRAND_IN_SUBDOMAIN';
  static const brandInPath = 'BRAND_IN_PATH';
  static const lookalikeDomain = 'LOOKALIKE_DOMAIN';

  // Context (message-level)
  static const urgencyContext = 'URGENCY_CONTEXT';
  static const urgencyTaglish = 'URGENCY_TAGLISH';
}

/// A single piece of evidence contributing to the score.
class Signal {
  const Signal({
    required this.code,
    required this.weight,
    required this.reason,
    this.severity = Severity.medium,
    this.category = SignalCategory.lexical,
    this.brand,
  });

  final String code;
  final int weight;

  /// Human-readable explanation shown to the user. Never a bare code.
  final String reason;

  final Severity severity;
  final SignalCategory category;

  /// The impersonated brand, when the signal identifies one. Structured so
  /// callers never have to parse it back out of [reason].
  final String? brand;

  @override
  String toString() => 'Signal($code, $weight, ${severity.wire})';
}

/// The complete result of scoring a URL.
class ScoreBreakdown {
  const ScoreBreakdown({
    required this.score,
    required this.verdict,
    required this.signals,
    this.allowlistedInstitution,
    this.brandImpersonated,
  });

  /// 0-100.
  final int score;

  final Verdict verdict;

  /// Ordered strongest-first, so the UI can show the top reasons directly.
  final List<Signal> signals;

  /// Set when the registrable domain is a verified PH institution.
  final String? allowlistedInstitution;

  /// Set when a brand was squatted, e.g. `GCASH`.
  final String? brandImpersonated;

  List<String> get reasons => signals.map((s) => s.reason).toList(growable: false);

  List<String> get signalCodes =>
      signals.map((s) => s.code).toList(growable: false);

  bool hasCode(String code) => signals.any((s) => s.code == code);

  /// True when the engine recommends a cloud deep-analysis call.
  bool get needsCloudAnalysis => verdict != Verdict.safe;
}

/// Structural facts about a parsed URL.
class ParsedUrl {
  const ParsedUrl({
    required this.original,
    required this.normalized,
    required this.scheme,
    required this.host,
    required this.registrableDomain,
    required this.subdomain,
    required this.suffix,
    required this.path,
    required this.query,
    required this.port,
    required this.isIpHost,
    required this.isPunycode,
    required this.isShortener,
    required this.hasUserInfo,
    required this.urlLength,
    required this.subdomainDepth,
    required this.domainEntropy,
    required this.digitRatio,
    required this.hyphenCount,
    required this.hasAtInAuthority,
  });

  final String original;
  final String normalized;
  final String scheme;
  final String host;

  /// e.g. `bdo.com.ph` — the unit the allowlist matches on.
  final String registrableDomain;

  final String subdomain;
  final String suffix;
  final String path;
  final String query;
  final int? port;

  final bool isIpHost;
  final bool isPunycode;
  final bool isShortener;
  final bool hasUserInfo;
  final bool hasAtInAuthority;

  final int urlLength;
  final int subdomainDepth;
  final double domainEntropy;
  final double digitRatio;
  final int hyphenCount;

  @override
  String toString() => 'ParsedUrl($normalized, registrable=$registrableDomain)';
}

/// Thrown when a string cannot be treated as a scannable URL.
class InvalidUrlException implements Exception {
  const InvalidUrlException(this.message);

  final String message;

  @override
  String toString() => 'InvalidUrlException: $message';
}
