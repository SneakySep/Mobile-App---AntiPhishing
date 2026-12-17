# Architecture

## System shape

```
┌────────────────────────────────────────────────────────────────────┐
│  Flutter app                                                       │
│                                                                    │
│  ┌──────────────────────────────────────────────────────────┐      │
│  │ Offline heuristic engine (Dart)          ~1-3 ms         │      │
│  │  allowlist → brand squat → lexical → urgency context     │      │
│  └────────────────────────┬─────────────────────────────────┘      │
│                           │ verdict + score + signal codes         │
│                           ▼                                        │
│  ┌──────────────────────────────────────────────────────────┐      │
│  │ Escalation policy                                        │      │
│  │  shortener OR score ≥ 25 OR unknown domain → cloud       │      │
│  └────────────────────────┬─────────────────────────────────┘      │
└───────────────────────────┼────────────────────────────────────────┘
                            │  normalized URL + short on-device signals
                            ▼
┌────────────────────────────────────────────────────────────────────┐
│  FastAPI                                                           │
│                                                                    │
│  normalize ──▶ lexical+brand rescore ──▶ community blocklist        │
│       │                                                            │
│       ├── allowlisted & clean ──▶ answer, no network               │
│       │                                                            │
│       └── deep path:                                               │
│             Redis cache ──▶ SSRF-safe redirect expansion            │
│                              │                                     │
│                              ▼                                     │
│                    ┌─────────┴──────────┬─────────────┐            │
│                    │ WHOIS age          │ TLS inspect │            │
│                    │ Safe Browsing      │ VirusTotal  │            │
│                    └─────────┬──────────┴─────────────┘            │
│                              ▼                                     │
│                    fusion → score 0-100 → verdict                  │
│                              │                                     │
│                    Redis cache + anonymised scan_logs              │
└────────────────────────────────────────────────────────────────────┘
```

## Why the split is where it is

The on-device engine exists for three reasons, in priority order:

1. **Privacy.** A message that never leaves the phone cannot leak. Most smishing
   is caught lexically — a brand name on a `.xyz` domain with "na-suspend" in the
   text needs no cloud round trip.
2. **Latency.** A notification arrives, the user taps it within seconds. A 400 ms
   cloud round trip is the difference between a warning and a fait accompli.
3. **Cost.** Cloud calls cost money and API quota. The allowlist short-circuit
   means the vast majority of legitimate links cost nothing.

The cloud exists for what the phone cannot know: domain age, certificate
history, redirect chains, and global threat intelligence.

## The single source of truth for brand intel

`shared/ph_intel.json` is read by both the Python backend and the Dart client.
If the two engines disagreed about what `gcash.com` is, a link could be SAFE on
the phone and DANGEROUS in the cloud. That is worse than either engine alone.
`scripts/sync_intel.py` regenerates the Dart constant from the JSON, and
`mobile/packages/safelink_detection/test/intel_sync_test.dart` fails if the two
ever drift.

### Allowlist matching: root domains and their subdomains

The allowlist matches a **host** against each verified domain, accepting the
domain itself and anything under it:

| Host | Matched? | Why |
|---|---|---|
| `gcash.com` | yes | exact |
| `accounts.gcash.com` | yes | subdomain of a verified domain |
| `www.gov.ph` | yes | subdomain of a verified domain |
| `gcash.com.verify-login.xyz` | **no** | does not end with `.gcash.com`; it ends with `.xyz` |
| `notgcash.com` | **no** | not a subdomain, a different registrable domain |
| `evil.com.ph` | **no** | `com.ph` is openly registrable and is not allowlisted |

Two things make this safe. First, matching is on the host with a leading-dot
boundary, so `notgcash.com` cannot match `gcash.com`. Second, no openly
registrable public suffix (`com.ph`, `ph`, `com`) is ever allowlisted, so no
attacker-registrable name inherits trust.

`gov.ph` **is** allowlisted, which means `evil.gov.ph` is trusted. That is
intentional: registration under `gov.ph` is government-controlled, so a host
there cannot be squatted the way `evil.com.ph` can. The residual risk is
subdomain *takeover* (a dangling CNAME claimed by a third party), which is a
different threat class, applies equally to bank subdomains, and is mitigated by
the threat-intel signals, which can still override the allowlist.

## Scoring model

Signals carry a weight and a human-readable reason. The score is a clamped sum.

| Signal class | Typical weight | Rationale |
|---|---|---|
| Safe Browsing hit | +70 | Authoritative; alone sufficient for DANGEROUS |
| Community blocklist | +55 | Confirmed by a human reviewer |
| VirusTotal ≥3 engines | +65 | Strong corroboration |
| Brand impersonation | +50 | The core PH threat; squat + bad TLD = DANGEROUS |
| Brand in subdomain of foreign domain | +40 | `gcash.com.evil.xyz` |
| Domain registered ≤7 days | +40 | Throwaway infrastructure |
| Raw IP host | +35 | No legitimate PH bank does this |
| Punycode / `@` redirect | +30 | Obfuscation |
| Domain < 30 days | +28 | Strong but not conclusive |
| Suspicious TLD | +22 | `.xyz`, `.top`, `.click`, ... |
| Urgency context (Taglish) | +18 | Only with a non-allowlisted link |
| Excess subdomains | +18 | |
| Shortener | +10 | Escalates to cloud |
| Allowlisted domain | −40 | Verified official |

Thresholds: `SAFE < 40 ≤ SUSPICIOUS < 70 ≤ DANGEROUS`.

**Allowlist is a floor, not a shield.** In `scoring.combine`, if any CRITICAL
signal from the `intel` or `infrastructure` category is present, the −40
allowlist credit is dropped entirely before summing. Without this, a Safe
Browsing hit (+70) on a compromised `gcash.com` would net to +30 and be reported
SAFE. This was caught by a test, not by review.

## SSRF defence

See `backend/app/services/ssrf.py` and `redirects.py`.

Every hop is validated: scheme restricted, hostname checked against internal
suffixes and IP literals, then DNS-resolved and *every* answer checked against a
blocked-network table covering loopback, RFC1918, CGNAT, link-local (cloud
metadata at 169.254.169.254), multicast, reserved, and the IPv6 equivalents
including IPv4-mapped addresses.

Connections use `max_keepalive_connections=0` so a validated address cannot be
swapped on a pooled socket, and `trust_env=False` so `HTTP_PROXY` cannot route
around the check. Bodies are never downloaded.

The check-to-connect DNS-rebinding window is closed at the socket layer:
`PinnedNetworkBackend` (`ssrf.py`) is installed as httpcore's network backend, so
every connection for a hop is opened against the exact IP that was validated —
httpcore never re-resolves the hostname. The TLS SNI and certificate check still
use the real hostname, so pinning the socket does not weaken TLS. A test asserts
the backend is attached to the transport used for redirect expansion.

## Data model

| Table | Contains | Deliberately excludes |
|---|---|---|
| `allowlist_domains` | Verified PH institution domains | — |
| `scam_domains` | Confirmed malicious domains, confidence, report count | Reporter identity |
| `scan_logs` | URL SHA-256, registrable domain, verdict, signal codes | Full URL, IP, message text |
| `scam_reports` | Reported URL/sender, category, salted reporter fingerprint | Raw IP, message body |

`scan_logs` is the reason aggregate reporting works without the database
becoming a surveillance log: you can count "1,204 GCash impersonations this
week" without being able to reconstruct anyone's messages.

## Failure modes

| Dependency down | Behaviour |
|---|---|
| Redis | Cache bypassed; rate limiting fails **closed** in production, open in dev |
| PostgreSQL | `/scan` returns 500; health reports `degraded` |
| Safe Browsing / VirusTotal | Degraded to heuristics + WHOIS + TLS; `intel_checked: false` in the response |
| WHOIS | `WHOIS_UNKNOWN` signal, small +8 penalty, never treated as safe |
| DNS for a target | `UNREACHABLE` signal (+10), **not** reported as an attack |

The last row matters: an earlier build raised `BlockedTargetError` for
unresolvable hosts, which told users their dead link was a server-side attack.
`UnresolvableHostError` now exists as a distinct type for exactly this reason.

## Extension points

- **New brand**: add to `shared/ph_intel.json`, run `scripts/sync_intel.py`.
- **New signal**: add a code constant and weight in `scoring.py`, mirror in Dart.
- **New intel source**: implement `check_*` returning a dataclass with `.reasons`,
  add to the `asyncio.gather` in `scanner.py`.
- **Promoting reports**: `app/seed/promote.py` groups non-rejected reports by
  registrable domain and promotes any with ≥ N distinct reporters into
  `scam_domains`, which the scanner reads as a hard block signal. Run it by
  hand with `make promote` (or `python -m app.seed.promote --min-reporters 3`).
  The API also runs it in-process every `PROMOTE_REPORTS_INTERVAL_SECONDS`
  (default 15 minutes, `0` disables it) via `app/jobs/promote_reports.py`, so
  reporting takes effect without an operator. The blocklist is checked on every
  scan and beats the Redis cache: a promoted domain overrides a cached SAFE
  verdict instead of waiting out the TTL.
- **Ambiguous authorities are rejected, not scored.** `normalize_url` refuses a
  URL whose authority contains a backslash, a percent-encoded host, or an
  invisible character, and refuses when its host disagrees with a browser's
  reading of the same authority. A URL two parsers disagree about must never be
  reported as a verified official domain; the Dart engine applies the same rule
  so the phone and the cloud agree.
