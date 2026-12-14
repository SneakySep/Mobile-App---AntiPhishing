import Flutter
import UIKit

/// iOS host application delegate.
///
/// Beyond the usual Flutter bootstrap, this registers the App Group bridge the
/// Dart layer expects. `lib/platform/deep_link_handler.dart` calls the
/// `ph.safelink.app/shared` method channel to read the URL the Share Extension
/// left behind; without this native side that call throws
/// `MissingPluginException` and the shared link is silently dropped.
///
/// No `ph.safelink.app/bridge` channel is registered here: that channel exists
/// on Android to let the notification listener reach the Dart engine, and iOS has
/// no equivalent (no `NotificationListenerService`). The Dart `NativeBridge`
/// treats the missing channel as "unsupported", which is the correct iOS
/// behaviour.
@main
@objc class AppDelegate: FlutterAppDelegate {

    /// Must match the channel name in `DeepLinkHandler`.
    private static let sharedChannelName = "ph.safelink.app/shared"

    override func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        GeneratedPluginRegistrant.register(with: self)

        if let controller = window?.rootViewController as? FlutterViewController {
            let channel = FlutterMethodChannel(
                name: Self.sharedChannelName,
                binaryMessenger: controller.binaryMessenger
            )
            channel.setMethodCallHandler { call, result in
                switch call.method {
                case "getSharedUrl":
                    // Only the URL crosses the App Group boundary. The message
                    // body is never written there by the extension.
                    result(AppGroupBridge.takePendingURL())
                case "setSharedUrl":
                    AppGroupBridge.setPendingURL(call.arguments as? String)
                    result(nil)
                default:
                    result(FlutterMethodNotImplemented)
                }
            }
        }

        return super.application(application, didFinishLaunchingWithOptions: launchOptions)
    }
}

/// The single string shared with the Share Extension: the URL to check.
enum AppGroupBridge {
    /// Must match the App Group in Runner.entitlements and in the Share
    /// Extension's entitlements (`group.ph.safelink.app`).
    static let appGroup = "group.ph.safelink.app"
    static let pendingURLKey = "pending_shared_url"

    /// Reads and clears the pending URL, so a link is only checked once.
    static func takePendingURL() -> String? {
        guard let defaults = UserDefaults(suiteName: appGroup) else { return nil }
        let value = defaults.string(forKey: pendingURLKey)
        if value != nil {
            defaults.removeObject(forKey: pendingURLKey)
        }
        return value
    }

    static func setPendingURL(_ url: String?) {
        guard let defaults = UserDefaults(suiteName: appGroup) else { return }
        defaults.set(url, forKey: pendingURLKey)
        defaults.synchronize()
    }
}
