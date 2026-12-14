/// Riverpod providers: the app's dependency graph.
///
/// Kept in one file so the wiring is auditable at a glance. Everything is
/// overridable in tests, which is how the widget tests run without a network
/// and without a real SQLite database.
library;

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../data/api_client.dart';
import '../data/history_store.dart';
import '../features/scan/scan_controller.dart';
import '../features/scan/scan_outcome.dart';
import 'config.dart';

/// The on-device engine. Stateless and const, so a single instance is fine.
final detectionEngineProvider = Provider<DetectionEngine>(
  (ref) => const DetectionEngine(),
);

final apiClientProvider = Provider<ApiClient>((ref) {
  final client = ApiClient();
  ref.onDispose(client.dispose);
  return client;
});

/// Local scan history. Overridden with [InMemoryHistoryStore] in tests.
final historyStoreProvider = Provider<HistoryRepository>((ref) {
  final store = createHistoryStore();
  // The SQLite store holds an open database handle; close it when the provider
  // is torn down (hot restart, test teardown) instead of leaking it.
  ref.onDispose(() => unawaited(store.close()));
  return store;
});

/// Whether cloud escalation is enabled. Users toggle this in Settings.
final cloudEnabledProvider = StateProvider<bool>(
  (ref) => AppConfig.cloudEnabledByDefault,
);

/// Light/dark/system. Defaults to following the device.
final themeModeProvider = StateProvider<ThemeMode>((ref) => ThemeMode.system);

/// The scan controller, wired to the current cloud setting.
final scanControllerProvider =
    StateNotifierProvider<ScanController, ScanOutcome?>((ref) {
  return ScanController(
    engine: ref.watch(detectionEngineProvider),
    api: ref.watch(apiClientProvider),
    history: ref.watch(historyStoreProvider),
    // Read the flag per scan rather than watching it: watching rebuilt (and
    // disposed) the controller whenever the user toggled the setting, which
    // could kill an in-flight scan.
    cloudEnabled: () => ref.read(cloudEnabledProvider),
  );
});

/// Scan history, newest first. Backed by the local store, never the network.
final historyProvider =
    AsyncNotifierProvider<HistoryNotifier, List<HistoryEntry>>(
  HistoryNotifier.new,
);

class HistoryNotifier extends AsyncNotifier<List<HistoryEntry>> {
  @override
  Future<List<HistoryEntry>> build() async {
    return ref.read(historyStoreProvider).recent(limit: AppConfig.historyLimit);
  }

  Future<void> refresh() async {
    state = AsyncData(
      await ref.read(historyStoreProvider).recent(limit: AppConfig.historyLimit),
    );
  }

  Future<void> remove(int id) async {
    await ref.read(historyStoreProvider).delete(id);
    state = AsyncData(
      await ref.read(historyStoreProvider).recent(limit: AppConfig.historyLimit),
    );
  }

  Future<void> clear() async {
    await ref.read(historyStoreProvider).clear();
    state = const AsyncData([]);
  }
}
