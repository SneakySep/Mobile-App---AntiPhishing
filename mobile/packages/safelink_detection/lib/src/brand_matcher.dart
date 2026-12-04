/// Brand impersonation and typosquatting detection.
///
/// Ported from `backend/app/services/scoring.py` with the same guards, because
/// both false positives found during Phase 1 live in this logic:
///
///   1. Edit-distance matching only for brands of 5+ characters. `bit` is two
///      edits from `jnt`, and flagging bit.ly as a J&T impersonation is the kind
///      of false positive that teaches users to ignore the app.
///   2. Hyphenated labels are split before comparison, so `gcsh-login` is caught
///      as a typo of `gcash` rather than compared as one long token.
///
/// Matching is deterministic (shortest token first) so the reported brand name
/// is stable across runs and across the two engines.
library;

import 'ph_intel_data.dart';

/// Leetspeak and visual substitutions seen in real PH smishing.
const Map<String, String> _lookalikeMap = {
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '8': 'b',
  'rn': 'm',
  'vv': 'w',
  'cl': 'd',
  'ii': 'u',
};

/// Strip lookalike substitutions so `gc4sh` normalizes to `gcash`.
String deleet(String value) {
  var out = value.toLowerCase();
  _lookalikeMap.forEach((from, to) {
    out = out.replaceAll(from, to);
  });
  return out;
}

/// Bounded Levenshtein distance. Returns [cap] + 1 as soon as it is exceeded,
/// which keeps this cheap enough to run on every notification.
int levenshtein(String a, String b, {int cap = 3}) {
  if ((a.length - b.length).abs() > cap) return cap + 1;

  var previous = List<int>.generate(b.length + 1, (i) => i);
  for (var i = 1; i <= a.length; i++) {
    final current = List<int>.filled(b.length + 1, 0);
    current[0] = i;
    var rowMin = i;
    for (var j = 1; j <= b.length; j++) {
      final cost = a.codeUnitAt(i - 1) == b.codeUnitAt(j - 1) ? 0 : 1;
      final value = _min3(
        previous[j] + 1,
        current[j - 1] + 1,
        previous[j - 1] + cost,
      );
      current[j] = value;
      if (value < rowMin) rowMin = value;
    }
    if (rowMin > cap) return cap + 1;
    previous = current;
  }
  return previous[b.length];
}

int _min3(int a, int b, int c) {
  final m = a < b ? a : b;
  return m < c ? m : c;
}

/// Brands sorted shortest-first, so `gcash` wins over its alias `g-cash` and the
/// reported brand is deterministic.
final List<String> _sortedBrands = (kBrandTokens.toList()
      ..sort((a, b) {
        final byLength = a.length.compareTo(b.length);
        return byLength != 0 ? byLength : a.compareTo(b);
      }));

/// Detect a brand squatted inside a single domain label.
///
/// Catches `gcash-login`, `gc4sh`, `gcashh`, `gcsh` (one-char typo), `mayaph`.
/// Returns the canonical brand token, or null.
String? looksLikeBrand(String domainLabel) {
  final label = domainLabel.toLowerCase();
  final segments = label
      .split('-')
      .where((s) => s.isNotEmpty)
      .toList(growable: false);
  final candidates = segments.isEmpty ? <String>[label] : segments;

  for (final token in _sortedBrands) {
    if (token.length < 3) continue;
    final tokenDeleeted = deleet(token);

    for (final segment in candidates) {
      final segmentDeleeted = deleet(segment);

      // Direct or deleet-substituted containment.
      if (segment.contains(token) || segmentDeleeted.contains(tokenDeleeted)) {
        return token;
      }

      // Typosquat by edit distance. Two guards, both learned from real false
      // positives:
      //   * brands of 5+ characters only — short brands collide with ordinary
      //     words ('bit' is two edits from 'jnt');
      //   * length difference of at most 1 — without this, 'shop' is two edits
      //     from 'shopee' and every e-commerce mention gets flagged.
      if (token.length >= 5 &&
          segment.length >= 3 &&
          (segment.length - token.length).abs() <= 1 &&
          levenshtein(segmentDeleeted, tokenDeleeted) <= 2) {
        return token;
      }

      // Brand as a prefix or suffix of a longer segment: 'gcashph', 'phbdo'.
      if (token.length >= 4 &&
          (segment.startsWith(token) || segment.endsWith(token))) {
        return token;
      }
    }
  }
  return null;
}

/// All brand tokens appearing anywhere in [text] (case-insensitive).
Set<String> brandsIn(String text) {
  final lowered = text.toLowerCase();
  return kBrandTokens.where(lowered.contains).toSet();
}

/// Look up the verified allowlist entry for a host.
///
/// Matches the registrable domain **and its subdomains**, which is what
/// "trust exact root domains and verified subdomains" means in practice:
/// `accounts.gcash.com` and `www.gov.ph` must be trusted, because the brand
/// controls everything under its own domain.
///
/// This does NOT open a bypass. The check is on the *host*, and a host only
/// matches if it genuinely sits under the allowlisted domain. The classic attack
/// `gcash.com.verify-login.xyz` has host `gcash.com.verify-login.xyz`, which does
/// not end with `.gcash.com` — it ends with `.xyz` — so it misses. The reverse
/// direction is what matters and it holds.
///
/// Public suffixes that allow open registration (`com.ph`, `ph`) must never be
/// allowlisted, or every domain under them would inherit trust. `gov.ph` is
/// safe to allowlist because registration under it is government-controlled.
AllowlistEntry? allowlistEntryFor(String hostOrDomain) {
  final target = hostOrDomain.toLowerCase();
  if (target.isEmpty) return null;

  for (final entry in kAllowlist) {
    if (target == entry.domain) return entry;
    if (target.endsWith('.${entry.domain}')) return entry;
  }
  return null;
}
