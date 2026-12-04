/// SQLite-backed history for real devices.
///
/// Imported only on IO platforms. Web resolves to the in-memory store instead,
/// because `sqflite` ships no web implementation and would throw on first use.
library;

import 'package:path/path.dart' as p;
import 'package:sqflite/sqflite.dart';

import 'history_store_base.dart';

class SqliteHistoryStore implements HistoryRepository {
  SqliteHistoryStore({Database? database}) : _injected = database;

  final Database? _injected;
  Database? _db;

  /// Hard cap. An unbounded local log is both a privacy liability and a
  /// performance one.
  static const int maxEntries = 500;

  Future<Database> _open() async {
    if (_injected != null) return _injected!;
    final existing = _db;
    if (existing != null) return existing;

    final dir = await getDatabasesPath();
    final db = await openDatabase(
      p.join(dir, 'safelink_history.db'),
      version: 1,
      onCreate: (db, version) async {
        await db.execute('''
          CREATE TABLE history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            verdict TEXT NOT NULL,
            score INTEGER NOT NULL,
            reasons TEXT NOT NULL DEFAULT '',
            scanned_at INTEGER NOT NULL,
            source TEXT NOT NULL DEFAULT 'manual',
            domain TEXT NOT NULL DEFAULT ''
          )
        ''');
        await db.execute(
          'CREATE INDEX idx_history_scanned_at ON history (scanned_at DESC)',
        );
      },
    );
    _db = db;
    return db;
  }

  @override
  Future<int> insert(HistoryEntry entry) async {
    final db = await _open();
    final id = await db.insert('history', entry.toMap());
    await _trim(db);
    return id;
  }

  @override
  Future<List<HistoryEntry>> recent({int limit = 100}) async {
    final db = await _open();
    final rows = await db.query(
      'history',
      orderBy: 'scanned_at DESC',
      limit: limit,
    );
    return rows.map(HistoryEntry.fromMap).toList(growable: false);
  }

  @override
  Future<int> delete(int id) async {
    final db = await _open();
    return db.delete('history', where: 'id = ?', whereArgs: [id]);
  }

  @override
  Future<int> clear() async {
    final db = await _open();
    return db.delete('history');
  }

  @override
  Future<int> count() async {
    final db = await _open();
    final result = await db.rawQuery('SELECT COUNT(*) AS c FROM history');
    return (result.first['c'] as int?) ?? 0;
  }

  Future<void> _trim(Database db) async {
    final total = await count();
    if (total <= maxEntries) return;
    await db.rawDelete(
      'DELETE FROM history WHERE id IN ('
      'SELECT id FROM history ORDER BY scanned_at ASC LIMIT ?)',
      [total - maxEntries],
    );
  }

  @override
  Future<void> close() async {
    await _db?.close();
    _db = null;
  }
}

/// Factory used by the platform facade in `history_store.dart`.
HistoryRepository createPlatformHistoryStore() => SqliteHistoryStore();
