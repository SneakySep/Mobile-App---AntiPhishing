/// Platform-selected history store.
///
/// `sqflite` declares only android, ios and macos. On web there is no
/// implementation, so `SqliteHistoryStore._open()` would throw the moment the
/// History screen reads. This facade picks the right implementation at compile
/// time:
///
///   * IO (Android, iOS, macOS, Windows, Linux) -> [SqliteHistoryStore]
///   * Web                                      -> [InMemoryHistoryStore]
///
/// Everything else imports this file and stays platform-agnostic.
library;

import 'history_store_base.dart';
import 'history_store_sqlite.dart'
    if (dart.library.js_interop) 'history_store_web.dart';

export 'history_store_base.dart';

/// The store for the current platform.
HistoryRepository createHistoryStore() => createPlatformHistoryStore();
