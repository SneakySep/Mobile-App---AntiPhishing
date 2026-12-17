/// Merging rules for the two detection engines.
///
/// The on-device engine and the cloud engine can disagree. The rule everywhere
/// in the app is the same and security-relevant: **the worse verdict wins.**
/// Taking the softer answer would let a failed or weaker cloud call silence a
/// warning the phone already earned.
///
/// This logic used to exist in more than one place (`ScanController` and
/// `NativeBridge`). A rule that decides what a user is warned about must exist
/// once.
library;

import 'package:safelink_detection/safelink_detection.dart';

/// The more severe of two verdicts.
Verdict worstVerdict(Verdict a, Verdict b) => a.index >= b.index ? a : b;

/// The higher of two risk scores.
int worstScore(int a, int b) => a >= b ? a : b;

/// Merge reasons from both engines, first list first, preserving order and
/// dropping exact duplicates.
List<String> mergeReasons(List<String> first, List<String> second) {
  final out = <String>[];
  for (final reason in [...first, ...second]) {
    if (!out.contains(reason)) out.add(reason);
  }
  return out;
}

/// The registrable domain of [url], or '' when it cannot be parsed.
///
/// Used for history rows. Never throws: an unparsable URL is a history entry
/// with no domain, not a crash.
String registrableDomainOf(String url) {
  try {
    return parseUrl(url).registrableDomain;
  } on InvalidUrlException {
    return '';
  }
}
