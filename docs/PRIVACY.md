# Privacy

SafeLink PH is built on one rule: **the message never leaves the phone.**

SMS in the Philippines routinely carries OTPs, account balances, full names, and
home addresses. A phishing scanner that uploads messages to be analysed is a
surveillance system with a security feature attached. This document states
exactly what moves, where, and why.

## What leaves the device

| Data | Leaves device? | Where | Why |
|---|---|---|---|
| Message body | **Never** | — | Contains OTPs, balances, names |
| Sender ID / phone number | Only if the user taps "Report" | `POST /api/v1/report` | Needed to action a report |
| Extracted URL (normalized) | Yes, when escalated | `POST /api/v1/scan` | The whole point of cloud analysis |
| Urgency phrase fragments | Yes, optional, ≤8 × 60 chars | `POST /api/v1/scan` | Corroborates the on-device verdict |
| On-device verdict | Yes, optional | `POST /api/v1/scan` | Telemetry on engine agreement |
| Device ID | **Never** | — | No device identifiers are collected |
| Precise location | **Never** | — | Country is hardcoded `PH` |
| Contact list | **Never** | — | No contacts permission is requested |

The scan request schema uses `extra="forbid"`. A client bug that tries to send a
`message` field is rejected with HTTP 422 rather than silently accepted. There is
a test for this.

## What the backend stores

`scan_logs` holds a **SHA-256 of the normalized URL**, the registrable domain,
the verdict, the risk score, and signal codes. It does not hold the URL itself,
the query string, the caller's IP, or any message content.

The hash is one-way and unsalted per-row, which means an operator who already
knows a URL can confirm it was scanned. That is the intended trade-off: it
supports "was this campaign seen before" without enabling reconstruction of
anyone's browsing.

`scam_reports` stores the reported URL (necessarily — a reviewer must see it) and
a **salted hash of the reporter's IP**, used only to stop one device inflating a
report count. The raw IP is not stored.

## What third parties see

Only when a URL is escalated to deep analysis:

| Third party | Receives | Notes |
|---|---|---|
| Google Safe Browsing | The normalized URL | Standard threat lookup |
| VirusTotal | The normalized URL | **Read-only lookup** — we never submit unknown URLs for scanning, because that would leak user links into a public corpus |
| WHOIS servers | The registrable domain | Inherent to WHOIS |
| The target site itself | A HEAD/GET request | Unavoidable when checking redirects |

The target site learns that *someone* checked a link from our server IP — not who,
and not the surrounding message.

## On-device guarantees

- The heuristic engine runs entirely in Dart with no network access.
- The allowlist is bundled and refreshed from `/api/v1/allowlist` (public data).
- Scan history is stored locally in SQLite and is never synced.
- The Android `NotificationListenerService` reads notification text **in memory
  only**. It extracts URLs, scores them locally, and discards the text. It does
  not write notification content to disk or transmit it.

## Permissions and why

| Platform | Permission | Justification |
|---|---|---|
| Android | `BIND_NOTIFICATION_LISTENER_SERVICE` | Read incoming SMS/IM notifications to extract URLs |
| Android | `POST_NOTIFICATIONS` | Show the warning notification |
| Android | `CAMERA` | QR scanning |
| Android | `INTERNET` | Cloud escalation |
| iOS | Share Extension | User-initiated sharing of a message/URL |
| iOS | `ILMessageFilterExtension` | Offline filtering of unknown senders |

No `READ_SMS`. No contacts. No location. No accessibility service.

## User controls

- Cloud escalation can be disabled entirely (offline-only mode); the app then
  relies on the local engine and says so in the result.
- History can be cleared from the History screen.
- Reports are opt-in and per-item.

## Reporting to authorities

The app provides a one-tap shortcut to NTC: forward the message to **7726** or
call **1555**, plus a link to the NTC complaint portal. Reporting to the NTC is
the user's action, performed in their own messaging app — SafeLink PH does not
forward messages on the user's behalf.
