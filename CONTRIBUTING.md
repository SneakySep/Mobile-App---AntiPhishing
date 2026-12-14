# Contributing to SafeLink PH

Thanks for your interest. SafeLink PH is an independent, privacy-first
phishing / smishing / quishing detector for Philippine mobile users. Bug reports,
detection-rule improvements, translations, and documentation fixes are all
welcome.

## Ground rules

- **Privacy is a hard constraint.** The message body, OTPs, account numbers and
  sender names must never leave the device. Only the normalized URL and short
  on-device signal fragments may be sent to the backend. Do not add a field that
  carries message text, and do not regress the guarantees in the README and
  [`docs/PRIVACY.md`](docs/PRIVACY.md).
- **Report vulnerabilities privately.** Follow [`SECURITY.md`](SECURITY.md);
  do not open a public issue with exploit details.

## Repository layout

See the "Repository layout" and "Build phases" sections of the
[README](README.md) for the map of `backend/`, `mobile/`, `shared/` and `docs/`.

## Development setup

Backend (Python 3.11):

```bash
cd backend
pip install -e ".[dev]"
docker compose -f ../docker-compose.yml up --build   # FastAPI + Postgres + Redis
```

Offline detection engine (pure Dart, no Flutter, no network):

```bash
cd mobile/packages/safelink_detection
dart pub get
```

Flutter app:

```bash
cd mobile
flutter pub get
```

## Before you open a pull request

Run the same checks CI runs and keep them green:

```bash
# backend
cd backend && ruff check app tests && pytest -q

# detection engine
cd mobile/packages/safelink_detection && dart analyze && dart test

# app
cd mobile && flutter analyze && flutter test
```

## Keeping the two engines in parity

The on-device Dart engine and the Python backend score the same cases, and both
are pinned to one parity corpus (`mobile/packages/safelink_detection/tool/parity_check.dart`
and `backend/tests/test_scoring.py`). If you change a weight or signal on one
side, update the other — otherwise one of the suites fails by design.

## Commit messages

Use a short, descriptive subject in plain prose (matching the existing history),
plus a body explaining *why* when it is not obvious. Split unrelated changes into
separate commits.

## Pull requests

- Describe what changed and why, and link any related issue.
- Keep the diff focused; a change that is easy to review is easy to merge.
- Note any platform or privacy impact.

## Reporting bugs and requesting changes

Open a GitHub issue and include the version or commit, the platform (Android,
iOS, web, backend), and the steps to reproduce.
