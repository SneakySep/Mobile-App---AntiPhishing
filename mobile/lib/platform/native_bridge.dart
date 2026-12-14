import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../core/platform_info.dart';
import '../core/providers.dart';
import '../data/api_client.dart';
import '../data/history_store.dart';
import '../data/models/scan_source.dart';

/// Something the native layer wants the UI to know about.
class BridgeEvent {
  const BridgeEvent.linkIntercepted(this.url);

  final String url;
}

/// Default cloud gate when the caller does not supply one (tests).
bool _alwaysCloudEnabled() => true;

/// Whether the Android notification shield is running.
///
/// `isSupportedPlatform` is false on iOS and on any build without the Android
/// channel, so the UI can hide the card rather than show a broken toggle.
class ShieldStatus {
  const ShieldStatus({
    required this.enabled,
    required this.permissionGranted,
    this.isSupportedPlatform = true,
  });

  final bool enabled;
  final bool permissionGranted;
  final bool isSupportedPlatform;

  static const ShieldStatus unsupported = ShieldStatus(
    enabled: false,
    permissionGranted: false,
    isSupportedPlatform: false,
  );

  bool get active => enabled && permissionGranted;
}

/// Dart side of the Android native bridge.
///
/// Two channels, both implemented in `MainActivity.kt`:
///   * `ph.safelink.app/bridge` — the notification service asks Dart to score
///     URLs it extracted. Dart answers with a verdict; the service raises the
///     warning notification.
///   * `ph.safelink.app/links`  — app control: link interception, opening a URL
///     after approval, and the notification-shield status/settings.
///
/// On iOS these channels are absent; every call degrades to a no-op, so the same
/// Dart code runs on both platforms.
class NativeBridge {
  NativeBridge({
    required DetectionEngine engine,
    required ApiClient api,
    required HistoryRepository history,
    bool Function()? cloudEnabled,
    MethodChannel? bridgeChannel,
    MethodChannel? linksChannel,
  })  : _engine = engine,
        _api = api,
        _history = history,
        _cloudEnabled = cloudEnabled ?? _alwaysCloudEnabled,
        _bridge = bridgeChannel ?? const MethodChannel('ph.safelink.app/bridge'),
        _links = linksChannel ?? const MethodChannel('ph.safelink.app/links');

  final DetectionEngine _engine;
  final ApiClient _api;
  final HistoryRepository _history;

  /// The user's cloud-escalation setting, read at scan time. The notification
  /// path must honour it too — otherwise turning off "Deep check in the cloud"
  /// would still send intercepted links to the network.
  final bool Function() _cloudEnabled;

  final MethodChannel _bridge;
  final MethodChannel _links;

  final _events = StreamController<BridgeEvent>.broadcast();

  /// Emits when a link is intercepted, so the UI can surface it.
  Stream<BridgeEvent> get events => _events.stream;

  bool _initialised = false;

  /// Register the handler the notification service calls into. Idempotent:
  /// safe to call from the app shell and from tests.
  void initialise() {
    if (_initialised) return;
    _initialised = true;
    _bridge.setMethodCallHandler(_handleNativeCall);
  }

  Future<dynamic> _handleNativeCall(MethodCall call) async {
    switch (call.method) {
      case 'scanNotificationUrls':
        return _scanNotificationUrls(call.arguments);

      case 'onLinkIntercepted':
        final args = call.arguments;
        if (args is Map && args['url'] is String) {
          _events.add(BridgeEvent.linkIntercepted(args['url'] as String));
        }
        return null;

      default:
        // Unknown method (e.g. a newer native build talking to an older Dart
        // handler). Answer with null rather than throwing, so version skew
        // surfaces as a no-op instead of an error envelope on the native side.
        return null;
    }
  }

  /// Score URLs from a notification and return a verdict map for the native side.
  ///
  /// Only the worst URL is escalated, and only when the local engine says it is
  /// warranted. The notification text never reaches here — Kotlin already
  /// reduced it to URLs.
  Future<Map<String, dynamic>> _scanNotificationUrls(dynamic arguments) async {
    if (arguments is! Map) return {'verdict': 'SAFE'};

    final urls = (arguments['urls'] as List?)?.cast<String>() ?? const [];
    if (urls.isEmpty) return {'verdict': 'SAFE'};

    ScanResult? worst;
    for (final url in urls) {
      try {
        final result = _engine.scanUrl(url);
        if (worst == null || result.score > worst.score) {
          worst = result;
        }
      } on InvalidUrlException {
        continue;
      }
    }

    if (worst == null) return {'verdict': 'SAFE'};

    final url = worst.primaryUrl ?? urls.first;
    var verdict = worst.verdict;
    var score = worst.score;
    var reason = worst.reasons.isNotEmpty
        ? worst.reasons.first
        : 'This link looks unsafe.';
    var reasons = worst.reasons;

    if (worst.shouldEscalateToCloud && _cloudEnabled()) {
      try {
        final remote = await _api.scanUrl(
          url,
          urgencyHits: worst.urgencyHits,
          clientVerdict: worst.verdict.wire,
          platform: scanPlatformName(),
        );
        // Never downgrade: a failed or softer cloud answer must not silence a
        // warning the on-device engine already earned.
        if (remote.verdict.index > verdict.index) {
          verdict = remote.verdict;
        }
        if (remote.riskScore > score) score = remote.riskScore;
        if (remote.reasons.isNotEmpty) reason = remote.reasons.first;
        reasons = _mergeReasons(remote.reasons, worst.reasons);
      } on ApiException {
        // Keep the local verdict.
      }
    }

    await _record(
      url: url,
      verdict: verdict.wire,
      score: score,
      reasons: reasons,
    );

    return {'verdict': verdict.wire, 'reason': reason, 'url': url};
  }

  List<String> _mergeReasons(List<String> first, List<String> second) {
    final out = <String>[];
    for (final reason in [...first, ...second]) {
      if (!out.contains(reason)) out.add(reason);
    }
    return out;
  }

  Future<void> _record({
    required String url,
    required String verdict,
    required int score,
    required List<String> reasons,
  }) async {
    try {
      await _history.insert(
        HistoryEntry(
          url: url,
          verdict: verdict,
          score: score,
          reasons: reasons,
          scannedAt: DateTime.now(),
          source: ScanSource.notification.wire,
          domain: _domainOf(url),
        ),
      );
    } on Object {
      // History is best-effort; never fail a scan over it.
    }
  }

  String _domainOf(String url) {
    try {
      return parseUrl(url).registrableDomain;
    } on InvalidUrlException {
      return '';
    }
  }

  /// Whether the notification shield is enabled in system settings.
  Future<ShieldStatus> getShieldStatus() async {
    try {
      final result = await _links.invokeMapMethod<String, dynamic>(
        'getShieldStatus',
      );
      if (result == null) return ShieldStatus.unsupported;
      return ShieldStatus(
        enabled: result['enabled'] as bool? ?? false,
        permissionGranted: result['permissionGranted'] as bool? ?? false,
        isSupportedPlatform: result['isSupportedPlatform'] as bool? ?? true,
      );
    } on MissingPluginException {
      // iOS, or a build without the native module. Not an error.
      return ShieldStatus.unsupported;
    } on PlatformException {
      return ShieldStatus.unsupported;
    }
  }

  /// Ask for the Android 13+ notification permission, if it is needed.
  Future<void> requestNotificationPermission() async {
    try {
      await _links.invokeMethod<void>('requestNotificationPermission');
    } on MissingPluginException {
      // Nothing to request on this platform.
    } on PlatformException {
      // The user can still grant it from system settings.
    }
  }

  /// Open the system screen where notification access is granted.
  Future<void> openNotificationSettings() async {
    try {
      await _links.invokeMethod<void>('openNotificationSettings');
    } on MissingPluginException {
      // Nothing to open on this platform.
    } on PlatformException {
      // The user can still enable it manually from system settings.
    }
  }

  /// Open a URL in the real browser, after the user has approved it.
  Future<bool> openUrl(String url) async {
    try {
      return await _links.invokeMethod<bool>('openUrl', {'url': url}) ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  /// Drain any URL captured before Flutter was ready.
  Future<String?> takePendingUrl() async {
    try {
      return await _links.invokeMethod<String>('getPendingUrl');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  void dispose() {
    _bridge.setMethodCallHandler(null);
    _events.close();
  }
}

final nativeBridgeProvider = Provider<NativeBridge>((ref) {
  final bridge = NativeBridge(
    engine: ref.watch(detectionEngineProvider),
    api: ref.watch(apiClientProvider),
    history: ref.watch(historyStoreProvider),
    cloudEnabled: () => ref.read(cloudEnabledProvider),
  );
  bridge.initialise();
  ref.onDispose(bridge.dispose);
  return bridge;
});