# Security policy

SafeLink PH is a security tool, so please report vulnerabilities privately.

## Reporting a vulnerability

**Do not open a public issue with exploit details.**

Use GitHub's private vulnerability reporting:

<https://github.com/SneakySep/Mobile-App---AntiPhishing/security/advisories/new>

Please include:

- the affected component (Flutter app, Android bridge, backend, detection engine)
- a description of the issue and its impact
- reproduction steps or a proof of concept
- the version or commit you tested

I will acknowledge the report as soon as I can and coordinate a fix and
disclosure timeline with you.

## Scope

This policy covers the code in this repository, including the offline detection
engine, the Android notification listener, and the FastAPI backend. It does not
cover third-party services or the phone's operating system.

## Safe testing

Only test against systems and accounts you own or have explicit permission to
test. Do not send real phishing messages to other people.
