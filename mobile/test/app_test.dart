import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safelink_detection/safelink_detection.dart';
import 'package:safelink_ph/core/providers.dart';
import 'package:safelink_ph/l10n/app_strings.dart';
import 'package:safelink_ph/data/api_client.dart';
import 'package:safelink_ph/data/history_store.dart';
import 'package:safelink_ph/data/models/scan_response.dart';
import 'package:safelink_ph/features/dashboard/dashboard_screen.dart';
import 'package:safelink_ph/features/history/history_screen.dart';
import 'package:safelink_ph/features/scan/scan_controller.dart';
import 'package:safelink_ph/features/scan/scan_outcome.dart';

/// Widget tests. These run on the Dart VM with no emulator, which means the UI
/// logic is verified on every build rather than only when someone remembers to
/// open a simulator.
void main() {
  Widget wrap(Widget child, {List<Override> overrides = const []}) {
    return ProviderScope(
      overrides: overrides,
      child: MaterialApp(home: child),
    );
  }

  group('DashboardScreen', () {
    testWidgets('renders the paste box and both entry points', (tester) async {
      await tester.pumpWidget(wrap(
        const DashboardScreen(),
        overrides: [
          historyStoreProvider.overrideWithValue(InMemoryHistoryStore()),
        ],
      ));

      expect(find.text('SafeLink PH'), findsOneWidget);
      expect(find.byType(TextField), findsOneWidget);
      expect(find.text('Check this link'), findsOneWidget);
      expect(find.text('Scan a QR code'), findsOneWidget);
    });

    testWidgets('states the privacy guarantee on the home screen',
        (tester) async {
      await tester.pumpWidget(wrap(
        const DashboardScreen(),
        overrides: [
          historyStoreProvider.overrideWithValue(InMemoryHistoryStore()),
        ],
      ));

      // The promise must be visible, not buried in settings.
      expect(
        find.textContaining('never leave this phone'),
        findsOneWidget,
      );
    });

    testWidgets('does nothing when the box is empty', (tester) async {
      final store = InMemoryHistoryStore();
      await tester.pumpWidget(wrap(
        const DashboardScreen(),
        overrides: [historyStoreProvider.overrideWithValue(store)],
      ));

      await tester.tap(find.text('Check this link'));
      await tester.pumpAndSettle();

      expect(await store.count(), 0);
    });

    testWidgets('scanning a phishing message records history and shows a result',
        (tester) async {
      final store = InMemoryHistoryStore();
      await tester.pumpWidget(wrap(
        const DashboardScreen(),
        overrides: [
          historyStoreProvider.overrideWithValue(store),
          // The message is DANGEROUS, so the controller will try to escalate.
          // Keep the suite hermetic: the cloud call must not leave the VM.
          apiClientProvider.overrideWithValue(_OfflineApi()),
        ],
      ));

      await tester.enterText(
        find.byType(TextField),
        'Na-suspend po ang GCash account ninyo. Mag-verify dito: '
        'https://gcash-verify.xyz/login',
      );
      await tester.tap(find.text('Check this link'));
      await tester.pumpAndSettle();

      expect(await store.count(), 1);
      final entry = (await store.recent()).first;
      expect(entry.verdict, 'DANGEROUS');
      expect(entry.url, contains('gcash-verify.xyz'));
      expect(entry.source, 'manual');

      // The result sheet is up and names the verdict and the brand.
      expect(find.text('Dangerous'), findsOneWidget);
      expect(find.textContaining('GCASH'), findsWidgets);
    });

    testWidgets('a legitimate bank link is reported safe', (tester) async {
      final store = InMemoryHistoryStore();
      await tester.pumpWidget(wrap(
        const DashboardScreen(),
        overrides: [
          historyStoreProvider.overrideWithValue(store),
          // An allowlisted link must never reach the network.
          apiClientProvider.overrideWithValue(_NeverCalledApi()),
        ],
      ));

      await tester.enterText(
        find.byType(TextField),
        'Your BDO account was credited. Log in at '
        'https://www.bdo.com.ph/online-banking',
      );
      await tester.tap(find.text('Check this link'));
      await tester.pumpAndSettle();

      expect(find.text('Safe'), findsOneWidget);
      final entry = (await store.recent()).first;
      expect(entry.verdict, 'SAFE');
    });
  });

  group('HistoryScreen', () {
    testWidgets('empty state explains that history is local', (tester) async {
      await tester.pumpWidget(wrap(
        const HistoryScreen(),
        overrides: [
          historyStoreProvider.overrideWithValue(InMemoryHistoryStore()),
        ],
      ));
      await tester.pumpAndSettle();

      expect(find.text('No checks yet'), findsOneWidget);
      expect(find.textContaining('never uploaded'), findsOneWidget);
    });

    testWidgets('lists entries newest first with verdict badges',
        (tester) async {
      final store = InMemoryHistoryStore(seed: [
        HistoryEntry(
          url: 'https://gcash-verify.xyz/login',
          verdict: 'DANGEROUS',
          score: 90,
          reasons: const ['Imitates GCash'],
          scannedAt: DateTime(2026, 11, 27, 10),
          domain: 'gcash-verify.xyz',
        ),
        HistoryEntry(
          url: 'https://gcash.com/login',
          verdict: 'SAFE',
          score: 0,
          scannedAt: DateTime(2026, 11, 27, 9),
          domain: 'gcash.com',
        ),
      ]);

      await tester.pumpWidget(wrap(
        const HistoryScreen(),
        overrides: [historyStoreProvider.overrideWithValue(store)],
      ));
      await tester.pumpAndSettle();

      expect(find.text('gcash-verify.xyz'), findsOneWidget);
      expect(find.text('gcash.com'), findsOneWidget);
      expect(find.text('Dangerous'), findsOneWidget);
      expect(find.text('Safe'), findsOneWidget);
    });

    testWidgets('clearing history asks first, then empties it', (tester) async {
      final store = InMemoryHistoryStore(seed: [
        HistoryEntry(
          url: 'https://example.com',
          verdict: 'SAFE',
          score: 0,
          scannedAt: DateTime(2026, 11, 27),
        ),
      ]);

      await tester.pumpWidget(wrap(
        const HistoryScreen(),
        overrides: [historyStoreProvider.overrideWithValue(store)],
      ));
      await tester.pumpAndSettle();

      await tester.tap(find.byIcon(Icons.delete_outline_rounded));
      await tester.pumpAndSettle();

      expect(find.text('Clear history?'), findsOneWidget);

      // Cancelling must not delete anything.
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(await store.count(), 1);

      await tester.tap(find.byIcon(Icons.delete_outline_rounded));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Clear'));
      await tester.pumpAndSettle();

      expect(await store.count(), 0);
    });
  });

  group('ScanController', () {
    test('local verdict is published before any network call', () async {
      final store = InMemoryHistoryStore();
      final controller = ScanController(
        engine: const DetectionEngine(),
        api: _NeverCalledApi(),
        history: store,
      );

      await controller.scanUrl('https://gcash.com/login');

      expect(controller.state, isNotNull);
      expect(controller.state!.local.verdict, Verdict.safe);
      // An allowlisted link must not trigger a cloud call.
      expect(controller.state!.remote, isNull);
      expect(controller.state!.isEscalating, isFalse);
    });

    test('invalid url is reported without crashing', () async {
      final controller = ScanController(
        engine: const DetectionEngine(),
        api: _NeverCalledApi(),
        history: InMemoryHistoryStore(),
      );

      await controller.scanUrl('javascript:alert(1)');

      expect(controller.state, isNotNull);
      expect(controller.state!.inputError, isNotNull);
      // Nothing was analysed, so it must not be described as a cloud failure.
      expect(controller.state!.remoteError, isNull);
    });

    test('message with no link produces no verdict and no history', () async {
      final store = InMemoryHistoryStore();
      final controller = ScanController(
        engine: const DetectionEngine(),
        api: _NeverCalledApi(),
        history: store,
      );

      await controller.scanText('Kumain ka na ba?');

      expect(controller.state!.local.primaryUrl, isNull);
      expect(await store.count(), 0);
    });
  });

  group('Taglish localization', () {
    Widget localizedDashboard() => ProviderScope(
          overrides: [
            historyStoreProvider.overrideWithValue(InMemoryHistoryStore()),
          ],
          child: const MaterialApp(
            locale: Locale('fil'),
            localizationsDelegates: [
              AppStrings.delegate,
              GlobalMaterialLocalizations.delegate,
              GlobalWidgetsLocalizations.delegate,
              GlobalCupertinoLocalizations.delegate,
            ],
            supportedLocales: AppStrings.supportedLocales,
            home: DashboardScreen(),
          ),
        );

    testWidgets('the dashboard renders in Taglish when the locale is fil',
        (tester) async {
      await tester.pumpWidget(localizedDashboard());
      await tester.pumpAndSettle();

      expect(find.text('Suriin ang link'), findsOneWidget);
      expect(find.text('I-scan ang QR code'), findsOneWidget);
      expect(find.textContaining('I-paste ang buong mensahe'), findsOneWidget);
    });

    test('verdict strings differ between English and Taglish', () {
      const en = AppStrings(Locale('en'));
      const fil = AppStrings(Locale('fil'));

      expect(en.verdictDangerous, 'Dangerous');
      expect(fil.verdictDangerous, 'Delikado');
      expect(fil.checkButton, 'Suriin ang link');
      expect(en.verdictSafe, 'Safe');
      expect(fil.verdictSafe, 'Ligtas');
    });

    test('unknown signal codes fall back to the engine reason', () {
      const fil = AppStrings(Locale('fil'));
      expect(fil.signalLabel('NOPE', fallback: 'engine reason'), 'engine reason');
      expect(fil.signalLabel('BRAND_IMPERSONATION', brand: 'gcash'),
          'Nagpapanggap na GCASH');
    });

    test('cloud signals become localised chips, not English reasons', () {
      const fil = AppStrings(Locale('fil'));
      const remote = RemoteScanResult(
        url: 'https://gcash-verify.xyz/login',
        finalUrl: 'https://gcash-verify.xyz/login',
        finalDomain: 'gcash-verify.xyz',
        verdict: Verdict.dangerous,
        riskScore: 80,
        reasons: ['An English backend sentence'],
        signals: [
          CloudSignal(
            code: 'WHOIS_UNKNOWN',
            weight: 8,
            reason: 'English',
            severity: 'low',
            category: 'infrastructure',
          ),
          CloudSignal(
            code: 'BRAND_IMPERSONATION',
            weight: 50,
            reason: 'English',
            severity: 'critical',
            category: 'brand',
            brand: 'gcash',
          ),
        ],
      );
      const outcome = ScanOutcome(
        local: ScanResult(
          breakdown: ScoreBreakdown(
            score: 0,
            verdict: Verdict.safe,
            signals: [],
          ),
          primaryUrl: 'https://gcash-verify.xyz/login',
          allUrls: [],
          urgencyHits: [],
          isTaglish: false,
          elapsedMicros: 0,
        ),
        remote: remote,
      );

      final labels = outcome.evidenceSignals
          .map((s) =>
              fil.signalLabel(s.code, brand: s.brand, fallback: s.reason))
          .toList();

      expect(labels, contains('Hindi ma-verify ang rehistro'));
      expect(labels, contains('Nagpapanggap na GCASH'));
      // The English backend sentence is not shown as evidence.
      expect(labels, isNot(contains('An English backend sentence')));
    });
  });
}

/// An ApiClient stand-in that fails the test if it is ever called.
///
/// Allowlisted and purely-lexical scans must never reach the network; if one
/// does, this throws and the test fails loudly.
class _NeverCalledApi extends ApiClient {
  @override
  Future<RemoteScanResult> scanUrl(
    String url, {
    List<String> urgencyHits = const [],
    String? clientVerdict,
    String platform = 'android',
  }) async {
    throw StateError('ApiClient.scanUrl was called but should not have been');
  }
}

/// ApiClient stand-in for tests that do expect an escalation attempt. It fails
/// the way an unreachable backend would — with an [ApiException] — so the
/// controller degrades to the on-device verdict without touching the network.
class _OfflineApi extends ApiClient {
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
