import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safelink_detection/safelink_detection.dart';
import 'package:safelink_ph/data/api_client.dart';
import 'package:safelink_ph/data/history_store.dart';
import 'package:safelink_ph/data/models/scan_response.dart';
import 'package:safelink_ph/platform/native_bridge.dart';

/// Tests for the Dart side of the Android bridge.
///
/// The MethodChannel is mocked, so this verifies the contract the Kotlin
/// notification service depends on: given URLs, return a verdict map with a
/// human-readable reason. Getting this shape wrong means the native side
/// silently shows nothing.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const bridgeChannel = MethodChannel('ph.safelink.app/bridge');
  const linksChannel = MethodChannel('ph.safelink.app/links');

  late List<MethodCall> nativeCalls;

  setUp(() {
    nativeCalls = [];

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bridgeChannel, (call) async {
      nativeCalls.add(call);
      return null;
    });

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(linksChannel, (call) async {
      nativeCalls.add(call);
      if (call.method == 'openUrl') return true;
      if (call.method == 'getPendingUrl') return 'https://example.com';
      return null;
    });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bridgeChannel, null);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(linksChannel, null);
  });

  NativeBridge buildBridge({HistoryRepository? history}) {
    return NativeBridge(
      engine: const DetectionEngine(),
      api: _StubApi(),
      history: history ?? InMemoryHistoryStore(),
      bridgeChannel: bridgeChannel,
      linksChannel: linksChannel,
    );
  }

  /// Invoke the handler the way Kotlin would.
  Future<Map<String, dynamic>?> callNative(
    NativeBridge bridge,
    String method,
    dynamic arguments,
  ) async {
    final result = await TestDefaultBinaryMessengerBinding
        .instance.defaultBinaryMessenger
        .handlePlatformMessage(
      bridgeChannel.name,
      bridgeChannel.codec.encodeMethodCall(
        MethodCall(method, arguments),
      ),
      (_) {},
    );
    if (result == null) return null;
    final decoded = bridgeChannel.codec.decodeEnvelope(result);
    if (decoded is! Map) return null;
    return Map<String, dynamic>.from(decoded);
  }

  group('scanNotificationUrls', () {
    test('a phishing link returns DANGEROUS with a reason', () async {
      final store = InMemoryHistoryStore();
      final bridge = buildBridge(history: store);
      bridge.initialise();

      final verdict = await callNative(bridge, 'scanNotificationUrls', {
        'package': 'com.google.android.apps.messaging',
        'urls': ['https://gcash-verify.xyz/login'],
      });

      expect(verdict, isNotNull);
      expect(verdict!['verdict'], 'DANGEROUS');
      expect(verdict['reason'], isA<String>());
      expect((verdict['reason'] as String).isNotEmpty, isTrue);
      expect(verdict['url'], contains('gcash-verify.xyz'));

      // The notification scan must land in history.
      expect(await store.count(), 1);
      expect((await store.recent()).first.source, 'notification');
    });

    test('cloud disabled keeps the notification path offline', () async {
      final calling = _RecordingApi();
      final bridge = NativeBridge(
        engine: const DetectionEngine(),
        api: calling,
        history: InMemoryHistoryStore(),
        cloudEnabled: () => false,
        bridgeChannel: bridgeChannel,
        linksChannel: linksChannel,
      );
      bridge.initialise();

      // A DANGEROUS link that the engine would normally escalate.
      final verdict = await callNative(bridge, 'scanNotificationUrls', {
        'package': 'com.google.android.apps.messaging',
        'urls': ['https://gcash-verify.xyz/login'],
      });

      expect(verdict!['verdict'], 'DANGEROUS');
      // The user turned the cloud check off; nothing may leave the device.
      expect(calling.wasCalled, isFalse);
    });

    test('an official link returns SAFE', () async {
      final bridge = buildBridge();
      bridge.initialise();

      final verdict = await callNative(bridge, 'scanNotificationUrls', {
        'package': 'com.google.android.apps.messaging',
        'urls': ['https://gcash.com/promos'],
      });

      expect(verdict!['verdict'], 'SAFE');
    });

    test('an empty url list returns SAFE without error', () async {
      final bridge = buildBridge();
      bridge.initialise();

      final verdict = await callNative(bridge, 'scanNotificationUrls', {
        'package': 'com.google.android.apps.messaging',
        'urls': <String>[],
      });

      expect(verdict!['verdict'], 'SAFE');
    });

    test('malformed arguments do not crash the listener', () async {
      final bridge = buildBridge();
      bridge.initialise();

      final verdict = await callNative(
        bridge,
        'scanNotificationUrls',
        'not-a-map',
      );

      expect(verdict!['verdict'], 'SAFE');
    });

    test('the worst url in a batch decides the verdict', () async {
      final bridge = buildBridge();
      bridge.initialise();

      final verdict = await callNative(bridge, 'scanNotificationUrls', {
        'package': 'com.google.android.apps.messaging',
        'urls': [
          'https://gcash.com/promos',
          'https://jnt-redelivery.top/pay',
        ],
      });

      expect(verdict!['verdict'], isNot('SAFE'));
      expect(verdict['url'], contains('jnt-redelivery'));
    });
  });

  group('link interception', () {
    test('onLinkIntercepted emits an event', () async {
      final bridge = buildBridge();
      bridge.initialise();

      final events = <BridgeEvent>[];
      final sub = bridge.events.listen(events.add);

      await callNative(bridge, 'onLinkIntercepted', {
        'url': 'https://gcash-verify.xyz/login',
      });
      await Future<void>.delayed(Duration.zero);

      expect(events, hasLength(1));
      expect(events.first.url, contains('gcash-verify'));

      await sub.cancel();
      bridge.dispose();
    });

    test('openUrl forwards to the native channel', () async {
      final bridge = buildBridge();
      bridge.initialise();

      final opened = await bridge.openUrl('https://gcash.com');

      expect(opened, isTrue);
      expect(
        nativeCalls.any((c) => c.method == 'openUrl'),
        isTrue,
      );
    });

    test('takePendingUrl drains the captured link', () async {
      final bridge = buildBridge();
      bridge.initialise();

      expect(await bridge.takePendingUrl(), 'https://example.com');
    });
  });

  group('missing platform', () {
    test('openUrl returns false when the channel is absent', () async {
      // Simulates iOS, where these channels do not exist.
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(linksChannel, null);

      final bridge = buildBridge();
      bridge.initialise();

      expect(await bridge.openUrl('https://gcash.com'), isFalse);
      expect(await bridge.takePendingUrl(), isNull);
    });
  });
}

/// ApiClient stub that never reaches the network.
class _StubApi extends ApiClient {
  @override
  Future<RemoteScanResult> scanUrl(
    String url, {
    List<String> urgencyHits = const [],
    String? clientVerdict,
    String platform = 'android',
  }) async {
    throw const ApiException('offline in tests');
  }
}

/// Records whether a cloud escalation was attempted, so a test can assert that
/// it was not.
class _RecordingApi extends ApiClient {
  bool wasCalled = false;

  @override
  Future<RemoteScanResult> scanUrl(
    String url, {
    List<String> urgencyHits = const [],
    String? clientVerdict,
    String platform = 'android',
  }) async {
    wasCalled = true;
    throw const ApiException('should not be called');
  }
}
