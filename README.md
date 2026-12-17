# SafeLink PH

[![CI](https://github.com/SneakySep/Mobile-App---AntiPhishing/actions/workflows/ci.yml/badge.svg)](https://github.com/SneakySep/Mobile-App---AntiPhishing/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Privacy-first phishing / smishing / quishing detection for Philippine mobile users.

> **Project status:** The Android debug build has been installed and run on a
> physical phone. The notification listener is verified, but the end-to-end SMS
> warning still needs a test message that contains a URL. The iOS host project is
> incomplete, release builds fall back to debug signing until a keystore is
> supplied, and detection is
> heuristic: false positives and false negatives are possible.

> **Independent project.** Not affiliated with GCash, Maya, the NTC, or any bank
> or telco. Brand names are used only to detect impersonation.

SafeLink PH inspects links **on the device first** and only transmits the
normalized URL, plus a few short on-device signals, to the cloud. Message
bodies, OTPs, account numbers and sender names never leave the phone.

```
┌──────────────────────────────┐        ┌──────────────────────────────┐
│  Flutter app (Android/iOS)   │        │  FastAPI backend             │
│                              │        │                              │
│  NotificationListenerService │        │  POST /api/v1/scan           │
│  ACTION_VIEW interceptor     │──URL──▶│   ├─ Redis cache (6h/24h)    │
│  Share Extension (iOS)       │  only  │   ├─ SSRF-safe unshortener   │
│  QR scanner (mobile_scanner) │        │   ├─ WHOIS + TLS inspection  │
│  Offline Dart heuristic      │◀─JSON──│   ├─ Safe Browsing + VT      │
│  scorer (ms, no network)     │        │   └─ fused risk score 0-100  │
└──────────────────────────────┘        └──────────────┬───────────────┘
                                                       │
                                          ┌────────────┴────────────┐
                                          │ PostgreSQL   │  Redis   │
                                          │ allowlists   │  cache   │
                                          │ scam reports │  limits  │
                                          │ scan logs    │          │
                                          └──────────────┴──────────┘
```

## Screenshots

| Home | Dangerous verdict | Dark mode |
|------|-------------------|-----------|
| <img src="docs/screenshots/home.png" alt="Home screen" width="260"> | <img src="docs/screenshots/verdict-danger.png" alt="Dangerous verdict" width="260"> | <img src="docs/screenshots/settings-dark.png" alt="Dark mode" width="260"> |

## Repository layout

```
Mobile-App---AntiPhishing/
├── docker-compose.yml          # FastAPI + PostgreSQL + Redis
├── .env.example
├── Makefile
├── docs/
│   ├── ARCHITECTURE.md
│   ├── PRIVACY.md
│   └── screenshots/
├── backend/                    # Python 3.11 / FastAPI
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── alembic/
│   ├── app/
│   │   ├── main.py
│   │   ├── core/               # config, redis, rate limit, logging, errors
│   │   ├── db/                 # SQLAlchemy base, session, models
│   │   ├── schemas/            # Pydantic v2 request/response contracts
│   │   ├── services/           # url normalize, ssrf, redirects, whois, tls,
│   │   │                       # safe browsing, virustotal, scoring, scanner
│   │   ├── api/v1/             # scan, report, allowlist, health
│   │   └── seed/               # PH allowlist seed data
│   └── tests/
├── mobile/                     # Flutter app
│   ├── lib/
│   │   ├── core/               # config, providers, theme
│   │   ├── data/               # api client, history stores, models
│   │   ├── features/           # dashboard, scan, qr, history, report, settings
│   │   ├── l10n/               # English and Filipino/Taglish strings
│   │   └── platform/           # native bridge, deep links
│   ├── packages/
│   │   └── safelink_detection/ # pure-Dart offline engine
│   ├── android/                # Kotlin NotificationListenerService
│   ├── ios/                    # Share + Message Filter sources
│   └── web/                    # browser build target
├── scripts/
│   └── sync_intel.py
└── shared/
    └── ph_intel.json           # one brand-intel source for Dart + Python
```

## Quick start (backend)

```bash
git clone https://github.com/SneakySep/Mobile-App---AntiPhishing.git
cd Mobile-App---AntiPhishing
cp .env.example .env          # add SAFE_BROWSING_API_KEY / VIRUSTOTAL_API_KEY
docker compose up --build
curl http://localhost:8000/api/v1/health
curl -X POST http://localhost:8000/api/v1/scan \
     -H 'content-type: application/json' \
     -d '{"url":"https://bit.ly/3xYzAbC"}'
```

Run tests locally:

```bash
cd backend
pip install -e ".[dev]"
pytest -q
```

## Build phases

| Phase | Scope | Status |
|-------|-------|--------|
| 1 | Monorepo, docker-compose, FastAPI, SSRF-safe unshortener, threat-intel fusion, Postgres models, tests | **done** |
| 2 | Dart offline detection engine (allowlist, typosquat, lexical, Taglish urgency) + test suite | **done** |
| 3 | Flutter UI + Android Kotlin bridge | **debug build installed and run on a physical phone; notification listener verified; SMS end-to-end warning pending a URL-bearing message** |
| 3b | iOS Share/Message-Filter extensions | **Swift sources and host `AppDelegate` with the App Group bridge are present; the Xcode project (`Runner.xcodeproj`) is not, so iOS does not build yet** |

## Phase 2: the offline engine

`mobile/packages/safelink_detection/` is a pure-Dart package with no Flutter
dependency and no network access. Isolating it means the security-critical core
is testable without a device, an emulator, or a backend.

```bash
cd mobile/packages/safelink_detection
dart pub get
dart test                        # 118 tests
dart run tool/parity_check.dart  # cross-engine parity corpus
```

```dart
const engine = DetectionEngine();
final result = engine.scanText(messageBody);

if (result.verdict != Verdict.safe) {
  // result.reasons -> show the user why
  // result.primaryUrl -> escalate to POST /api/v1/scan if needed
}
```

Both engines are pinned to the same 26-case parity corpus
(`tool/parity_check.dart` and `backend/tests/test_scoring.py`). Change a weight
on one side and the other suite fails.

## Phase 3: the app

```bash
cd mobile
flutter pub get
flutter analyze     # 0 errors, 0 warnings
flutter test        # 48 tests: widget, controller, settings, merge rules, fixture guard
```

The Flutter layer compiles and its tests pass on the Dart VM, with the API
client and history store faked. The Android debug build has been installed and
run on a physical phone; the notification listener is verified, but the
end-to-end SMS warning still needs a test message that contains a URL.

Release builds fall back to the debug signing config until you supply a keystore
in `mobile/android/key.properties` (copy `key.properties.example`); a
debug-signed APK must not be distributed.

The Android bridge is wired end-to-end: one `NativeBridge`
(`lib/platform/native_bridge.dart`) is constructed at app startup, so the
notification service can reach the Dart engine, and link interception drains
through the dashboard. When the Dart handler is unavailable the Kotlin service
falls back to its own lexical triage rather than dropping the warning.

iOS is **not buildable from this repository**: the Swift sources — including the
host `AppDelegate` and the App Group bridge (`ph.safelink.app/shared`) — are
present, but the Xcode project (`Runner.xcodeproj`) and its target wiring are not.
See [`mobile/ios/README.md`](mobile/ios/README.md) for what remains.

For production, `REPORT_FINGERPRINT_SALT` must be set to a unique value — the
backend refuses to boot in production with the development default.

### Design and language

The UI follows an "emergency sign, not app card" direction: the verdict is a
full-bleed, flat-colour banner with the big type a person reads at a glance, and
the evidence below it is plain-language chips ("Impersonates GCASH", "Unusual
domain ending") rather than the engine's numeric weights — the score and
weights appear only in debug builds. Atkinson Hyperlegible is bundled as an
asset (not fetched at runtime), because this is an offline privacy app. It is
distributed under the SIL Open Font License; see
[`mobile/assets/fonts/OFL.txt`](mobile/assets/fonts/OFL.txt).

Copy ships in **English and Filipino/Taglish** (`lib/l10n/app_strings.dart`),
selected from the device locale; `fil` is written in the app's natural Taglish
voice. Adding a string means one getter plus an entry in each language map.
Cloud-side evidence is localised too: signal *codes* (stable API surface) are
mapped to labels, so a backend signal renders as a Taglish chip rather than an
English sentence.

**Light and dark themes** are both defined (`AppTheme.light()/dark()`), with
signal colours carried as a `SignalColors` theme extension so accents stay
readable on either surface while the full-bleed verdict hero keeps white text.
The default follows the device; Settings has a System/Light/Dark control.

### Running it in a browser at phone width

`flutter build web --release` succeeds and the app boots clean at a 390x844
viewport, which is the fastest way to eyeball the UI without an emulator. The
history store resolves to `InMemoryHistoryStore` on web via a conditional import
in `lib/data/history_store.dart`, because `sqflite` has no web implementation.
History therefore does not survive a reload on web; that is deliberate, not a bug.

```bash
cd mobile
flutter build web --release
cd build/web && python -m http.server 8080
# open http://127.0.0.1:8080/ and use the browser's device toolbar
```

### Running on a physical Android phone

Wireless debugging (Android 11+) avoids a USB cable and keeps hot reload. Phone
and PC must be on the same Wi-Fi.

```powershell
# One-time pairing: enable Developer options -> Wireless debugging,
# tap "Pair device with pairing code", then use the IP:port and code shown.
$PHONE_IP = "192.168.1.50"                 # replace with your phone's IP
$PAIR_ENDPOINT = "${PHONE_IP}:PAIRING_PORT"
$DEBUG_ENDPOINT = "${PHONE_IP}:DEBUG_PORT"
adb pair $PAIR_ENDPOINT PAIRING_CODE

# Connect using the IP:port on the Wireless debugging screen.
adb connect $DEBUG_ENDPOINT
adb devices
```

Rather than exposing the backend to the LAN, forward the phone's loopback to
the PC over the existing adb connection:

```powershell
adb reverse tcp:8000 tcp:8000
cd mobile
flutter run -d $DEBUG_ENDPOINT `
  --dart-define=SAFELINK_API_URL=http://127.0.0.1:8000
```

The debug manifest allows cleartext HTTP, so `http://127.0.0.1:8000` works on
the phone. Release builds keep `usesCleartextTraffic="false"` and need an HTTPS
API URL. Without a backend, turn off **Settings -> Deep check in the cloud** and
the on-device engine handles everything offline.

### Testing the UI on a device

Debug builds ship a test-URL picker so the UI can be exercised without retyping
links. Tap the flask icon on the home screen, or open `/test-urls` in the web
build.

Cases live in `mobile/assets/test_urls.json`, grouped by expected verdict
(clean, escalation, dangerous, suspicious, full Taglish messages). Tap one and
it runs through the same `ScanController` the real app uses, then opens the
result sheet.

Each case pins an expected verdict, and a red dot appears next to any case the
engine now disagrees with. The fixture is guarded from both sides:
`test/test_url_fixture_test.dart` fails the build if any case's pinned verdict
disagrees with the Dart engine (it also rejects duplicate URLs, unknown verdicts,
and message cases that would be scanned as bare URLs), and
`backend/tests/test_scoring.py` pins the backend on the same inputs. To add a
case, edit the JSON and run both suites.

## Privacy guarantees

1. **Only the link, plus short signals.** The client sends the normalized URL,
   the urgency phrase fragments it found on device (short strings such as
   `na-suspend`, never the message body), and optionally its own verdict. The
   backend schema has no field for message text.
2. **No PII in logs.** `scan_logs` stores a SHA-256 of the URL, the registrable
   domain, the verdict and signal codes — never the full URL, never the sender.
3. **SSRF hardened.** Every redirect hop is resolved and checked against private,
   loopback, link-local and reserved ranges before a socket is opened.
4. **Rate limited.** Redis-backed per-IP counters on all write paths.

See `docs/PRIVACY.md` for the full data-flow table.

## Contributing

Contributions are welcome; see [`CONTRIBUTING.md`](CONTRIBUTING.md) for the
development setup and the checks to run before opening a pull request. This
project follows the [Contributor Covenant](CODE_OF_CONDUCT.md) code of conduct.

## Security

Please report vulnerabilities privately; see [`SECURITY.md`](SECURITY.md). Do
not open a public issue with exploit details.

## License

Code is released under the [MIT License](LICENSE). The bundled Atkinson
Hyperlegible font is licensed under the SIL Open Font License 1.1; see
[`mobile/assets/fonts/OFL.txt`](mobile/assets/fonts/OFL.txt) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
