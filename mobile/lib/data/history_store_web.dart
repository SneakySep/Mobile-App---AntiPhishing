/// Web history store.
///
/// Selected by the conditional import in `history_store.dart` when compiling
/// for web. There is no SQLite in the browser, and history is a local cache
/// rather than a system of record, so an in-memory store is the honest choice:
/// it works, and it does not pretend to persist.
library;

import 'history_store_base.dart';

/// Factory used by the platform facade in `history_store.dart`.
HistoryRepository createPlatformHistoryStore() => InMemoryHistoryStore();
