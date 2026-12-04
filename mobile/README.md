# SafeLink PH — Flutter app

This is the Flutter client for [SafeLink PH](../README.md). It scores links on
device, records scan history locally, and exposes the Android notification
shield that checks links in incoming messages.

## Quick start

```bash
flutter pub get
flutter analyze
flutter test
```

Run the app with a local backend:

```bash
flutter run --dart-define=SAFELINK_API_URL=http://127.0.0.1:8000
```

Without a backend, turn off **Settings → Deep check in the cloud** and the
on-device engine handles everything offline.

## Structure

- `lib/` — Flutter UI, state, API client, local history, localization
- `packages/safelink_detection/` — pure-Dart offline detection engine
- `android/` — Kotlin notification listener and link interceptor
- `ios/` — Share Extension and Message Filter sources (host project incomplete)
- `assets/` — bundled Atkinson Hyperlegible font and test URL fixtures

## Android notification shield

The listener is declared in `android/app/src/main/AndroidManifest.xml` and
implemented in `android/app/src/main/kotlin/ph/safelink/app/`. Grant
**Notification access** in Android settings, then enable **Deep check in the
cloud** if you want cloud escalation.

See the root [README](../README.md) for the full architecture, privacy model,
test commands, and physical-device setup.
