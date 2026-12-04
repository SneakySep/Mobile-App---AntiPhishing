"""Regenerate the Dart brand-intelligence file from shared/ph_intel.json.

The backend reads the JSON directly. Dart cannot read a JSON file at compile
time without an asset bundle round trip, and the detection engine must be
synchronous and offline, so the data is emitted as a Dart source constant.

Run after editing shared/ph_intel.json:

    python scripts/sync_intel.py

A test in the mobile suite asserts the generated file matches the JSON, so drift
fails CI rather than silently making the phone and the cloud disagree.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "shared" / "ph_intel.json"
TARGET = ROOT / "mobile" / "packages" / "safelink_detection" / "lib" / "src" / "ph_intel_data.dart"


def _dart_list(values: list[str], indent: str = "  ") -> str:
    return "\n".join(f"{indent}'{v}'," for v in values)


def render(data: dict) -> str:
    allowlist_entries = "\n".join(
        "  AllowlistEntry(\n"
        f"    domain: '{entry['domain']}',\n"
        f"    institution: '{entry['institution']}',\n"
        f"    category: '{entry['category']}',\n"
        f"    brands: [{', '.join(repr(b) for b in entry.get('brands', []))}],\n"
        "  ),"
        for entry in data["allowlist"]
    )

    urgency = data.get("urgency_triggers", {})
    urgency_lines = "\n".join(
        f"  '{lang}': [\n{_dart_list(phrases, '    ')}\n  ],"
        for lang, phrases in urgency.items()
    )

    ntc = data.get("ntc_report", {})

    return f"""// GENERATED FILE — do not edit by hand.
// Source: shared/ph_intel.json (version {data.get('version', 'unknown')})
// Regenerate with: python scripts/sync_intel.py
//
// This file is the on-device mirror of the backend's brand intelligence. Both
// engines must agree on what an official domain is; if they drift, a link can
// be SAFE on the phone and DANGEROUS in the cloud.

class AllowlistEntry {{
  const AllowlistEntry({{
    required this.domain,
    required this.institution,
    required this.category,
    required this.brands,
  }});

  final String domain;
  final String institution;
  final String category;
  final List<String> brands;
}}

const String kIntelVersion = '{data.get('version', 'unknown')}';

const List<AllowlistEntry> kAllowlist = [
{allowlist_entries}
];

const List<String> kBrandTokens = [
{_dart_list(sorted(data['brand_tokens']))}
];

const List<String> kShorteners = [
{_dart_list(sorted(data['shorteners']))}
];

const List<String> kSuspiciousTlds = [
{_dart_list(sorted(t.lstrip('.') for t in data['suspicious_tlds']))}
];

const Map<String, List<String>> kUrgencyTriggers = {{
{urgency_lines}
}};

const String kNtcHotline = '{ntc.get('hotline', '1555')}';
const String kNtcReportUrl = '{ntc.get('url', 'https://ntc.gov.ph/consumer-complaints/')}';
"""


def main() -> int:
    if not SOURCE.is_file():
        print(f"error: {SOURCE} not found", file=sys.stderr)
        return 1

    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(render(data), encoding="utf-8")

    print(f"wrote {TARGET.relative_to(ROOT)}")
    print(
        f"  {len(data['allowlist'])} allowlist entries, "
        f"{len(data['brand_tokens'])} brand tokens, "
        f"{len(data['shorteners'])} shorteners"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
