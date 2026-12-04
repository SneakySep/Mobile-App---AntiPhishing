/// Where a scan came from.
///
/// Stored in history so the user can tell a link they pasted apart from one the
/// notification shield caught for them. The wire value is what lands in the
/// local database, so it must stay stable.
enum ScanSource {
  manual('manual'),
  qr('qr'),
  notification('notification'),
  share('share');

  const ScanSource(this.wire);

  /// The string persisted in history and passed to the backend.
  final String wire;

  static ScanSource fromWire(String value) => switch (value) {
        'qr' => ScanSource.qr,
        'notification' => ScanSource.notification,
        'share' => ScanSource.share,
        _ => ScanSource.manual,
      };
}
