/// Taglish urgency detection.
///
/// Philippine smishing leans on a specific register: Tagalog-English code
/// switching with manufactured urgency. "Na-suspend na po ang account ninyo,
/// mag-verify na" is the canonical shape.
///
/// Two design rules:
///
///   1. Urgency only counts when the message also carries a non-allowlisted
///      link. "Your order has shipped" is normal marketing, and an app that
///      cries wolf on legitimate promos gets uninstalled.
///   2. Taglish hits weigh more than English-only hits, because English urgency
///      phrases appear in legitimate global marketing copy far more often than
///      Tagalog ones do in legitimate local copy.
///
/// Detection is substring-based on lowercased text. It is intentionally simple:
/// it must run in single-digit milliseconds inside a notification callback.
library;

import 'ph_intel_data.dart';

/// Phrases found in [text], deduplicated, in a stable order.
List<String> findUrgencyPhrases(String text) {
  if (text.isEmpty) return const [];

  final lowered = text.toLowerCase();
  final hits = <String>[];

  for (final phrases in kUrgencyTriggers.values) {
    for (final phrase in phrases) {
      if (lowered.contains(phrase) && !hits.contains(phrase)) {
        hits.add(phrase);
      }
    }
  }
  return hits;
}

/// True when at least one hit is Tagalog or Taglish rather than English.
///
/// The markers are Tagalog affixes and particles that do not appear in English
/// marketing copy: the verbal prefixes `na-`, `mag-`, `nag-`, `i-`, `ma-`, and
/// the particles `po`, `mo`, `ninyo`, `agad`.
bool isTaglish(List<String> hits) {
  const markers = ['na-', 'mag-', 'nag-', 'i-', 'ma-', 'po', 'mo', 'ninyo', 'agad', 'na po'];
  for (final hit in hits) {
    for (final marker in markers) {
      if (hit.contains(marker)) return true;
    }
  }
  return false;
}

/// Classify the urgency context of a message.
///
/// Returns null when nothing was found, so callers can distinguish "no urgency"
/// from "urgency detected but suppressed".
({List<String> hits, bool taglish})? analyzeUrgency(String text) {
  final hits = findUrgencyPhrases(text);
  if (hits.isEmpty) return null;
  return (hits: hits, taglish: isTaglish(hits));
}
