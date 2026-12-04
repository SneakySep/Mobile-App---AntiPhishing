import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../core/providers.dart';
import '../data/models/scan_source.dart';

/// Handles the two ways a link arrives from outside the app on iOS:
///
///   1. The Share Extension writes the URL to the App Group and opens
///      `safelinkph://scan`.
///   2. The user taps a link and iOS routes it to the app.
///
/// On Android the equivalent path is the MethodChannel in `native_bridge.dart`.
/// This class is the iOS counterpart and is a no-op on Android.
class DeepLinkHandler {
  DeepLinkHandler();

  /// Read the URL the Share Extension left in the App Group.
  ///
  /// The extension deliberately writes only the URL, never the message body.
  Future<String?> readSharedUrl() async {
    try {
      const channel = MethodChannel('ph.safelink.app/shared');
      return await channel.invokeMethod<String>('getSharedUrl');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Parse an incoming deep link.
  ///
  /// `safelinkph://scan` means "check whatever the extension left behind".
  /// `safelinkph://scan?url=...` carries the URL directly.
  Future<String?> handleDeepLink(Uri uri) async {
    if (uri.scheme != 'safelinkph') return null;

    if (uri.host == 'scan') {
      final direct = uri.queryParameters['url'];
      if (direct != null && direct.isNotEmpty) return direct;
      return readSharedUrl();
    }
    return null;
  }
}

final deepLinkHandlerProvider = Provider<DeepLinkHandler>(
  (ref) => DeepLinkHandler(),
);

/// Convenience: scan a URL that arrived from the share sheet.
Future<void> scanSharedUrl(WidgetRef ref, String url) async {
  await ref.read(scanControllerProvider.notifier).scanUrl(
        url,
        source: ScanSource.share,
      );
  await ref.read(historyProvider.notifier).refresh();
}
