/// The scan controller: orchestrates local scoring and cloud escalation.
///
/// This is where the privacy boundary is enforced in the client. The flow is:
///
///   1. Run the on-device engine. Always. It is milliseconds and needs no
///      network.
///   2. Decide whether to escalate, using the engine's own recommendation.
///   3. If escalating, send **only the URL** plus urgency phrase fragments.
///   4. Merge the two verdicts, taking the worse one.
///
/// The message text is never passed to the API client. It is not even in scope
/// by the time [scanText] calls [scanUrl].
library;

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../../core/platform_info.dart';
import '../../data/api_client.dart';
import '../../data/history_store.dart';
import '../../data/models/scan_response.dart';
import '../../data/models/scan_source.dart';
import 'scan_outcome.dart';

/// Default cloud gate when no callback is supplied (tests construct the
/// controller directly). A top-level function is a valid const default.
bool _alwaysCloudEnabled() => true;

class ScanController extends StateNotifier<ScanOutcome?> {
  ScanController({
    required DetectionEngine engine,
    required ApiClient api,
    required HistoryRepository history,
    bool Function()? cloudEnabled,
  })  : _engine = engine,
        _api = api,
        _history = history,
        _cloudEnabled = cloudEnabled ?? _alwaysCloudEnabled,
        super(null);

  final DetectionEngine _engine;
  final ApiClient _api;
  final HistoryRepository _history;

  /// Read at scan time rather than captured at construction, so toggling the
  /// setting does not rebuild (and dispose) the controller mid-scan.
  final bool Function() _cloudEnabled;

  /// Monotonic scan id. A scan that finishes after a newer one started is
  /// stale and must not clobber the newer result.
  int _seq = 0;
  bool _disposed = false;

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  bool _stale(int seq) => _disposed || seq != _seq;

  /// Scan a message body. The text is used locally and discarded.
  Future<void> scanText(
    String text, {
    ScanSource source = ScanSource.manual,
  }) async {
    final seq = ++_seq;
    final local = _engine.scanText(text);
    await _finish(seq, local, source: source);
  }

  /// Scan a single URL (from the paste box, a QR code, or a share intent).
  Future<void> scanUrl(
    String url, {
    ScanSource source = ScanSource.manual,
  }) async {
    final seq = ++_seq;
    try {
      final local = _engine.scanUrl(url);
      await _finish(seq, local, source: source);
    } on InvalidUrlException catch (e) {
      if (_stale(seq)) return;
      state = ScanOutcome(
        local: const ScanResult(
          breakdown: ScoreBreakdown(
            score: 0,
            verdict: Verdict.safe,
            signals: [],
          ),
          primaryUrl: null,
          allUrls: [],
          urgencyHits: [],
          isTaglish: false,
          elapsedMicros: 0,
        ),
        inputError: e.message,
      );
    }
  }

  Future<void> _finish(
    int seq,
    ScanResult local, {
    required ScanSource source,
  }) async {
    if (_stale(seq)) return;
    state = ScanOutcome(local: local);

    final url = local.primaryUrl;

    if (url == null || !_cloudEnabled() || !local.shouldEscalateToCloud) {
      await _record(local, source: source);
      return;
    }

    if (_stale(seq)) return;
    state = ScanOutcome(local: local, isEscalating: true);

    try {
      final remote = await _api.scanUrl(
        url,
        urgencyHits: local.urgencyHits,
        clientVerdict: local.verdict.wire,
        platform: scanPlatformName(),
      );
      if (_stale(seq)) return;
      state = ScanOutcome(local: local, remote: remote);
      await _record(local, remote: remote, source: source);
    } on ApiException catch (e) {
      if (_stale(seq)) return;
      // Degrade to the on-device verdict rather than showing an error page.
      // The user still gets a warning; they just do not get the deep analysis.
      state = ScanOutcome(local: local, remoteError: e.message);
      await _record(local, source: source);
    }
  }

  Future<void> _record(
    ScanResult local, {
    RemoteScanResult? remote,
    required ScanSource source,
  }) async {
    final url = local.primaryUrl;
    if (url == null) return;

    // Record the verdict the user actually saw: the worse of the two engines.
    // Recording the local verdict alone makes history disagree with the sheet
    // whenever the cloud found something the phone could not.
    final verdict =
        remote != null && remote.verdict.index > local.verdict.index
            ? remote.verdict.wire
            : local.verdict.wire;
    final score =
        remote != null && remote.riskScore > local.score
            ? remote.riskScore
            : local.score;
    final reasons = _mergeReasons(remote?.reasons ?? const [], local.reasons);

    try {
      await _history.insert(
        HistoryEntry(
          url: url,
          verdict: verdict,
          score: score,
          reasons: reasons,
          scannedAt: DateTime.now(),
          source: source.wire,
          domain: _domainOf(url),
        ),
      );
    } on Object {
      // History is best-effort; never fail a scan over it.
    }
  }

  List<String> _mergeReasons(List<String> first, List<String> second) {
    final out = <String>[];
    for (final reason in [...first, ...second]) {
      if (!out.contains(reason)) out.add(reason);
    }
    return out;
  }

  String _domainOf(String url) {
    try {
      return parseUrl(url).registrableDomain;
    } on InvalidUrlException {
      return '';
    }
  }

  void reset() => state = null;
}
