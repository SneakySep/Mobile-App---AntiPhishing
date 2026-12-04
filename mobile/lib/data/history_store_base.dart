/// History types shared by every platform.
///
/// This file must not import `sqflite` or any other IO-only package: it is
/// compiled for web too. The SQLite implementation lives in
/// `history_store_sqlite.dart` and is pulled in only on IO platforms.
library;

/// A scan recorded in local history.
///
/// Stored on device only and never synced. The full URL is kept because the
/// user needs to recognise what they scanned; the backend's anonymised log is
/// separate and holds only a hash.
class HistoryEntry {
  const HistoryEntry({
    this.id = 0,
    required this.url,
    required this.verdict,
    required this.score,
    this.reasons = const [],
    required this.scannedAt,
    this.source = 'manual',
    this.domain = '',
  });

  final int id;
  final String url;
  final String verdict;
  final int score;
  final List<String> reasons;
  final DateTime scannedAt;
  final String source;
  final String domain;

  /// Reasons are stored as one delimited field rather than a child table: the
  /// list is short, read-only, and never queried individually.
  static const String _separator = '\u0001';

  factory HistoryEntry.fromMap(Map<String, Object?> map) {
    final rawReasons = (map['reasons'] as String?) ?? '';
    return HistoryEntry(
      id: (map['id'] as int?) ?? 0,
      url: (map['url'] as String?) ?? '',
      verdict: (map['verdict'] as String?) ?? 'SAFE',
      score: (map['score'] as int?) ?? 0,
      reasons: rawReasons.isEmpty ? const [] : rawReasons.split(_separator),
      scannedAt: DateTime.fromMillisecondsSinceEpoch(
        (map['scanned_at'] as int?) ?? 0,
      ),
      source: (map['source'] as String?) ?? 'manual',
      domain: (map['domain'] as String?) ?? '',
    );
  }

  Map<String, Object?> toMap() => {
        if (id > 0) 'id': id,
        'url': url,
        'verdict': verdict,
        'score': score,
        'reasons': reasons.join(_separator),
        'scanned_at': scannedAt.millisecondsSinceEpoch,
        'source': source,
        'domain': domain,
      };
}

/// Storage contract for local scan history.
abstract class HistoryRepository {
  Future<int> insert(HistoryEntry entry);
  Future<List<HistoryEntry>> recent({int limit});
  Future<int> delete(int id);
  Future<int> clear();
  Future<int> count();
  Future<void> close();
}

/// In-memory history, used on web and in widget tests.
///
/// Web has no SQLite, and history is a local cache rather than a system of
/// record, so losing it on reload is acceptable. Tests use it because sqflite
/// has no platform channel on the Dart VM.
class InMemoryHistoryStore implements HistoryRepository {
  InMemoryHistoryStore({List<HistoryEntry>? seed}) : _entries = _seeded(seed) {
    _nextId = _entries.length + 1;
  }

  final List<HistoryEntry> _entries;
  int _nextId = 1;

  /// Seeded entries get real ids. Without them every row shares id 0, which
  /// collides when rows are used as widget keys.
  static List<HistoryEntry> _seeded(List<HistoryEntry>? seed) {
    if (seed == null) return [];
    var id = 1;
    return [
      for (final e in seed)
        HistoryEntry(
          id: id++,
          url: e.url,
          verdict: e.verdict,
          score: e.score,
          reasons: e.reasons,
          scannedAt: e.scannedAt,
          source: e.source,
          domain: e.domain,
        ),
    ];
  }

  @override
  Future<int> insert(HistoryEntry entry) async {
    final id = _nextId++;
    _entries.insert(
      0,
      HistoryEntry(
        id: id,
        url: entry.url,
        verdict: entry.verdict,
        score: entry.score,
        reasons: entry.reasons,
        scannedAt: entry.scannedAt,
        source: entry.source,
        domain: entry.domain,
      ),
    );
    return id;
  }

  @override
  Future<List<HistoryEntry>> recent({int limit = 100}) async =>
      _entries.take(limit).toList(growable: false);

  @override
  Future<int> delete(int id) async {
    final before = _entries.length;
    _entries.removeWhere((e) => e.id == id);
    return before - _entries.length;
  }

  @override
  Future<int> clear() async {
    final removed = _entries.length;
    _entries.clear();
    return removed;
  }

  @override
  Future<int> count() async => _entries.length;

  @override
  Future<void> close() async {}
}
