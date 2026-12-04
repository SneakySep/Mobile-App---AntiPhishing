/// SafeLink PH offline detection engine.
///
/// Pure Dart. No Flutter, no network, no platform channels. This package is the
/// security-critical core of the app and is deliberately isolated so it can be
/// tested without a device, an emulator, or a backend.
///
/// Typical use:
///
/// ```dart
/// final engine = DetectionEngine();
/// final result = engine.scanText(messageBody);
/// if (result.verdict != Verdict.safe) {
///   // show a warning; optionally escalate result.primaryUrl to the cloud
/// }
/// ```
library;

import 'src/brand_matcher.dart';
import 'src/models.dart';
import 'src/ph_intel_data.dart';
import 'src/scoring.dart';
import 'src/urgency.dart';
import 'src/url_parser.dart';

export 'src/models.dart';
export 'src/ph_intel_data.dart'
    show
        kIntelVersion,
        kNtcHotline,
        kNtcReportUrl,
        kAllowlist,
        kBrandTokens,
        kShorteners,
        kSuspiciousTlds,
        kUrgencyTriggers,
        AllowlistEntry;
export 'src/scoring.dart'
    show suspiciousThreshold, dangerousThreshold, combine, verdictFor;
export 'src/url_parser.dart'
    show extractUrls, parseUrl, splitHost, isIpLiteral, shannonEntropy;
export 'src/brand_matcher.dart'
    show looksLikeBrand, allowlistEntryFor, brandsIn, deleet, levenshtein;
export 'src/urgency.dart' show findUrgencyPhrases, isTaglish, analyzeUrgency;

/// The result of scanning a message or a single URL.
class ScanResult {
  const ScanResult({
    required this.breakdown,
    required this.primaryUrl,
    required this.allUrls,
    required this.urgencyHits,
    required this.isTaglish,
    required this.elapsedMicros,
  });

  final ScoreBreakdown breakdown;

  /// The most dangerous URL found, or null when the text contained none.
  final String? primaryUrl;

  /// Every URL extracted from the text.
  final List<String> allUrls;

  final List<String> urgencyHits;
  final bool isTaglish;

  /// How long the on-device scan took. Surfaced in the UI so users can see the
  /// engine is local, and in telemetry to catch performance regressions.
  final int elapsedMicros;

  Verdict get verdict => breakdown.verdict;
  int get score => breakdown.score;
  List<String> get reasons => breakdown.reasons;

  /// True when the engine recommends escalating to the cloud API.
  ///
  /// Shortened links always escalate: the on-device engine cannot see through
  /// them, and that is exactly what shorteners are for.
  bool get shouldEscalateToCloud {
    if (primaryUrl == null) return false;
    if (verdict != Verdict.safe) return true;
    try {
      return parseUrl(primaryUrl!).isShortener;
    } on InvalidUrlException {
      return false;
    }
  }
}

/// The on-device detection engine.
///
/// Stateless and cheap to construct; safe to keep as a singleton.
class DetectionEngine {
  const DetectionEngine();

  /// Scan a single URL.
  ///
  /// Throws [InvalidUrlException] if [url] is not a scannable http(s) URL.
  ScanResult scanUrl(String url) {
    final stopwatch = Stopwatch()..start();
    final parsed = parseUrl(url);
    final breakdown = _scoreParsed(parsed, const [], false);
    stopwatch.stop();

    return ScanResult(
      breakdown: breakdown,
      primaryUrl: parsed.normalized,
      allUrls: [parsed.normalized],
      urgencyHits: const [],
      isTaglish: false,
      elapsedMicros: stopwatch.elapsedMicroseconds,
    );
  }

  /// Scan a message body: extract URLs, score the worst one, and fold in
  /// Taglish urgency context.
  ///
  /// The message text is used here and discarded. It is never returned in the
  /// result and never transmitted.
  ScanResult scanText(String text) {
    final stopwatch = Stopwatch()..start();

    final urls = extractUrls(text);
    final urgency = analyzeUrgency(text);
    final urgencyHits = urgency?.hits ?? const <String>[];
    final taglish = urgency?.taglish ?? false;

    if (urls.isEmpty) {
      stopwatch.stop();
      // No link, no verdict. A message with no URL is not something this engine
      // can judge, and pretending otherwise would produce noise.
      return ScanResult(
        breakdown: const ScoreBreakdown(
          score: 0,
          verdict: Verdict.safe,
          signals: [],
        ),
        primaryUrl: null,
        allUrls: const [],
        urgencyHits: urgencyHits,
        isTaglish: taglish,
        elapsedMicros: stopwatch.elapsedMicroseconds,
      );
    }

    ScoreBreakdown? worst;
    String? worstUrl;

    for (final url in urls) {
      final ParsedUrl parsed;
      try {
        parsed = parseUrl(url);
      } on InvalidUrlException {
        continue;
      }
      final breakdown = _scoreParsed(parsed, urgencyHits, taglish);
      if (worst == null || breakdown.score > worst.score) {
        worst = breakdown;
        worstUrl = parsed.normalized;
      }
    }

    stopwatch.stop();

    return ScanResult(
      breakdown: worst ??
          const ScoreBreakdown(score: 0, verdict: Verdict.safe, signals: []),
      primaryUrl: worstUrl,
      allUrls: urls,
      urgencyHits: urgencyHits,
      isTaglish: taglish,
      elapsedMicros: stopwatch.elapsedMicroseconds,
    );
  }

  ScoreBreakdown _scoreParsed(
    ParsedUrl parsed,
    List<String> urgencyHits,
    bool taglish,
  ) {
    final entry = allowlistEntryFor(parsed.host);

    final signals = <Signal>[
      ...scoreLexical(parsed),
      ...scoreBrand(parsed),
      ...scoreContext(
        urgencyHits: urgencyHits,
        hasNonAllowlistedUrl: entry == null,
        taglish: taglish,
      ),
    ];

    final squatted = signals
        .where((s) =>
            s.code == SignalCode.brandImpersonation ||
            s.code == SignalCode.brandInSubdomain)
        .map((s) => s.brand)
        .whereType<String>()
        .firstOrNull;

    return combine(
      signals,
      allowlistedInstitution: entry?.institution,
      brandImpersonated: squatted,
    );
  }
}

/// Convenience: the allowlist version currently bundled in the app.
String get bundledIntelVersion => kIntelVersion;
