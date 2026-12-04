/// A single entry in the on-device scan history.
///
/// Stores the URL and the verdict. It deliberately does NOT store the message
/// that contained the URL — history is a list of links the user checked, not a
/// log of their SMS.
library;

import 'package:safelink_detection/safelink_detection.dart';

class ScanRecord {
  const ScanRecord({
    required this.url,
    required this.verdict,
    required this.score,
    required this.timestamp,
    this.topReason,
    this.source = 'manual',
  });

  final String url;
  final Verdict verdict;
  final int score;
  final DateTime timestamp;
  final String? topReason;

  /// Where the scan came from: manual, qr, notification, share.
  final String source;

  Map<String, dynamic> toJson() => {
        'url': url,
        'verdict': verdict.wire,
        'score': score,
        'timestamp': timestamp.toIso8601String(),
        'topReason': topReason,
        'source': source,
      };

  factory ScanRecord.fromJson(Map<String, dynamic> json) => ScanRecord(
        url: json['url'] as String? ?? '',
        verdict: Verdict.fromWire(json['verdict'] as String? ?? 'SAFE'),
        score: (json['score'] as num?)?.toInt() ?? 0,
        timestamp:
            DateTime.tryParse(json['timestamp'] as String? ?? '') ??
                DateTime.now(),
        topReason: json['topReason'] as String?,
        source: json['source'] as String? ?? 'manual',
      );
}
