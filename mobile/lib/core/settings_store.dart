/// Persisted user settings.
///
/// The two settings that must survive a restart are the privacy toggle
/// ("Deep check in the cloud") and the theme. A user who turned the network
/// check **off** and found it silently back on after relaunch would be right
/// to distrust the app, so this small store is the single source of truth for
/// both.
///
/// Kept separate from `providers.dart` so tests can inject an in-memory
/// implementation instead of touching platform channels.
library;

import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'config.dart';

/// Read/write contract. Async because the real implementation goes through a
/// platform channel; the in-memory one resolves immediately.
abstract class SettingsStore {
  Future<bool?> readCloudEnabled();
  Future<void> writeCloudEnabled(bool enabled);

  Future<ThemeMode?> readThemeMode();
  Future<void> writeThemeMode(ThemeMode mode);
}

class SharedPrefsSettingsStore implements SettingsStore {
  static const _kCloudEnabled = 'safelink.cloud_enabled';
  static const _kThemeMode = 'safelink.theme_mode';

  SharedPreferences? _prefs;

  Future<SharedPreferences> _instance() async =>
      _prefs ??= await SharedPreferences.getInstance();

  @override
  Future<bool?> readCloudEnabled() async {
    try {
      return (await _instance()).getBool(_kCloudEnabled);
    } on Exception {
      return null;
    }
  }

  @override
  Future<void> writeCloudEnabled(bool enabled) async {
    try {
      await (await _instance()).setBool(_kCloudEnabled, enabled);
    } on Exception {
      // A failed write costs a preference, never the session.
    }
  }

  @override
  Future<ThemeMode?> readThemeMode() async {
    try {
      final raw = (await _instance()).getString(_kThemeMode);
      return _decodeThemeMode(raw);
    } on Exception {
      return null;
    }
  }

  @override
  Future<void> writeThemeMode(ThemeMode mode) async {
    try {
      await (await _instance()).setString(_kThemeMode, _encodeThemeMode(mode));
    } on Exception {
      // See writeCloudEnabled.
    }
  }

  static ThemeMode? _decodeThemeMode(String? raw) => switch (raw) {
        'system' => ThemeMode.system,
        'light' => ThemeMode.light,
        'dark' => ThemeMode.dark,
        _ => null,
      };

  static String _encodeThemeMode(ThemeMode mode) => switch (mode) {
        ThemeMode.system => 'system',
        ThemeMode.light => 'light',
        ThemeMode.dark => 'dark',
      };
}

/// Test double: state in memory, no platform channel.
class InMemorySettingsStore implements SettingsStore {
  InMemorySettingsStore({bool? cloudEnabled, ThemeMode? themeMode})
      : _cloudEnabled = cloudEnabled,
        _themeMode = themeMode;

  bool? _cloudEnabled;
  ThemeMode? _themeMode;

  @override
  Future<bool?> readCloudEnabled() async => _cloudEnabled;

  @override
  Future<void> writeCloudEnabled(bool enabled) async => _cloudEnabled = enabled;

  @override
  Future<ThemeMode?> readThemeMode() async => _themeMode;

  @override
  Future<void> writeThemeMode(ThemeMode mode) async => _themeMode = mode;

  /// Current values, for assertions in tests.
  bool? get cloudEnabled => _cloudEnabled;
  ThemeMode? get themeMode => _themeMode;
}

/// Settings as the providers expose them.
class AppSettings {
  const AppSettings({
    required this.cloudEnabled,
    required this.themeMode,
  });

  final bool cloudEnabled;
  final ThemeMode themeMode;

  AppSettings copyWith({bool? cloudEnabled, ThemeMode? themeMode}) => AppSettings(
        cloudEnabled: cloudEnabled ?? this.cloudEnabled,
        themeMode: themeMode ?? this.themeMode,
      );

  /// Defaults used before (or without) persisted values.
  static AppSettings defaults() => const AppSettings(
        cloudEnabled: AppConfig.cloudEnabledByDefault,
        themeMode: ThemeMode.system,
      );
}
