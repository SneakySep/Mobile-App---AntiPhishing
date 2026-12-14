/// The platform name sent to the backend for telemetry.
///
/// The backend's `ScanRequest.platform` accepts exactly
/// `android | ios | web | cli | unknown`. Reporting every scan as `android`
/// (the old default) corrupted the cloud-side telemetry that tells us which
/// platform a campaign is hitting.
library;

import 'package:flutter/foundation.dart';

String scanPlatformName() {
  if (kIsWeb) return 'web';
  return switch (defaultTargetPlatform) {
    TargetPlatform.android => 'android',
    TargetPlatform.iOS => 'ios',
    _ => 'unknown',
  };
}
