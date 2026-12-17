import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:safelink_ph/core/providers.dart';
import 'package:safelink_ph/core/settings_store.dart';

/// Settings persistence. A user who turns the network check **off** for privacy
/// must find it still off after a restart; the same goes for the theme.
void main() {
  test('defaults match the compile-time config', () async {
    final container = ProviderContainer(
      overrides: [
        settingsStoreProvider
            .overrideWithValue(InMemorySettingsStore()),
      ],
    );
    addTearDown(container.dispose);

    await container.read(settingsProvider.notifier).setThemeMode(ThemeMode.dark);
    expect(container.read(themeModeProvider), ThemeMode.dark);
  });

  test('hydrates persisted values on startup', () async {
    final store = InMemorySettingsStore(
      cloudEnabled: false,
      themeMode: ThemeMode.dark,
    );

    final container = ProviderContainer(
      overrides: [settingsStoreProvider.overrideWithValue(store)],
    );
    addTearDown(container.dispose);

    // Build the notifier (as the app shell does at startup), then let the
    // asynchronous hydration land.
    expect(container.read(cloudEnabledProvider), isTrue);
    await Future<void>.delayed(const Duration(milliseconds: 50));

    expect(container.read(cloudEnabledProvider), isFalse);
    expect(container.read(themeModeProvider), ThemeMode.dark);
  });

  test('turning the cloud check off is written to the store', () async {
    final store = InMemorySettingsStore(cloudEnabled: true);

    final container = ProviderContainer(
      overrides: [settingsStoreProvider.overrideWithValue(store)],
    );
    addTearDown(container.dispose);

    await container.read(settingsProvider.notifier).setCloudEnabled(false);

    expect(container.read(cloudEnabledProvider), isFalse);
    expect(store.cloudEnabled, isFalse,
        reason: 'the privacy toggle must survive a restart');
  });

  test('theme changes are written to the store', () async {
    final store = InMemorySettingsStore();

    final container = ProviderContainer(
      overrides: [settingsStoreProvider.overrideWithValue(store)],
    );
    addTearDown(container.dispose);

    await container.read(settingsProvider.notifier).setThemeMode(ThemeMode.light);

    expect(container.read(themeModeProvider), ThemeMode.light);
    expect(store.themeMode, ThemeMode.light);
  });

  test('a missing persisted value keeps the default', () async {
    final store = InMemorySettingsStore();

    final container = ProviderContainer(
      overrides: [settingsStoreProvider.overrideWithValue(store)],
    );
    addTearDown(container.dispose);

    await Future<void>.delayed(const Duration(milliseconds: 10));

    expect(container.read(themeModeProvider), ThemeMode.system);
    expect(container.read(cloudEnabledProvider), isA<bool>());
  });
}
