/// App-wide configuration.
///
/// The API base URL is compile-time configurable so a release build cannot
/// accidentally point at localhost:
///
///   flutter build apk --dart-define=SAFELINK_API_URL=https://api.safelink.ph
library;

abstract final class AppConfig {
  /// Base URL of the SafeLink PH backend.
  ///
  /// Defaults to the Android emulator's host loopback for development. In a
  /// release build this must be overridden with --dart-define.
  static const String apiBaseUrl = String.fromEnvironment(
    'SAFELINK_API_URL',
    defaultValue: 'http://10.0.2.2:8000',
  );

  /// When false, the app never contacts the network and relies purely on the
  /// on-device engine. Users can toggle this in Settings.
  static const bool cloudEnabledByDefault = bool.fromEnvironment(
    'SAFELINK_CLOUD_ENABLED',
    defaultValue: true,
  );

  /// Request timeout for cloud escalation. Short: the user is waiting.
  static const Duration apiTimeout = Duration(seconds: 8);

  /// Maximum number of history entries kept on device.
  static const int historyLimit = 200;

  static const String appName = 'SafeLink PH';
  static const String privacyStatement =
      'Only the link is sent for deep analysis. Your message text never leaves '
      'this phone, and neither do your OTPs or sender details.';
}
