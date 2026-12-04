package ph.safelink.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * Main activity. Two jobs beyond hosting Flutter:
 *
 *   1. Register the MethodChannel the notification service uses to reach the
 *      Dart detection engine.
 *   2. Handle ACTION_VIEW intents, so SafeLink can be set as a link handler and
 *      check a URL before the browser opens it.
 */
class MainActivity : FlutterActivity() {

    companion object {
        private const val CHANNEL = "ph.safelink.app/bridge"
        private const val CHANNEL_LINKS = "ph.safelink.app/links"
        private const val NOTIFICATION_PERMISSION_REQUEST = 41002
    }

    private var bridgeChannel: MethodChannel? = null
    private var pendingUrl: String? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        bridgeChannel = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            CHANNEL,
        ).also { channel ->
            // Hand the channel to the notification service so it can scan while
            // the app is in the background.
            SafeLinkNotificationService.methodChannel = channel
        }

        // Channel for link interception: Dart asks Kotlin to open a URL in the
        // real browser once the user has approved it.
        MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            CHANNEL_LINKS,
        ).setMethodCallHandler { call, result ->
            when (call.method) {
                "openUrl" -> {
                    val url = call.argument<String>("url")
                    if (url.isNullOrBlank()) {
                        result.error("invalid_url", "No URL provided", null)
                        return@setMethodCallHandler
                    }
                    try {
                        startActivity(
                            Intent(Intent.ACTION_VIEW, Uri.parse(url))
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                        )
                        result.success(true)
                    } catch (e: Exception) {
                        result.error("cannot_open", e.message, null)
                    }
                }

                "getPendingUrl" -> {
                    result.success(pendingUrl)
                    pendingUrl = null
                }

                "getShieldStatus" -> result.success(shieldStatus())

                "openNotificationSettings" -> {
                    openNotificationListenerSettings()
                    result.success(true)
                }

                "requestNotificationPermission" -> {
                    maybeRequestNotificationPermission()
                    result.success(true)
                }

                else -> result.notImplemented()
            }
        }
    }

    /**
     * Report whether the notification listener is enabled.
     *
     * `permissionGranted` mirrors the listener grant because that is the gate
     * the UI describes ("link shield is on"). POST_NOTIFICATIONS is requested
     * separately when the user taps the enable button.
     */
    private fun shieldStatus(): Map<String, Any> {
        val enabled = isNotificationListenerEnabled()
        return mapOf(
            "enabled" to enabled,
            "permissionGranted" to enabled,
            "isSupportedPlatform" to true,
        )
    }

    private fun isNotificationListenerEnabled(): Boolean {
        val flat = Settings.Secure.getString(
            contentResolver,
            "enabled_notification_listeners",
        ) ?: return false
        return flat.split(':').any { it.contains(packageName) }
    }

    private fun openNotificationListenerSettings() {
        val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            startActivity(intent)
        } catch (e: Exception) {
            startActivity(
                Intent(Settings.ACTION_SETTINGS)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }

    private fun maybeRequestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                NOTIFICATION_PERMISSION_REQUEST,
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    /**
     * A link was routed to us because the user set SafeLink as a link handler.
     *
     * We do NOT open it. We capture it and let Dart score it; the user decides
     * whether to proceed. That is the entire point of registering for
     * ACTION_VIEW.
     */
    private fun handleIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_VIEW) return
        val data: Uri = intent.data ?: return
        if (data.scheme != "http" && data.scheme != "https") return

        val url = data.toString()
        pendingUrl = url

        // If Flutter is already up, push it straight through.
        bridgeChannel?.invokeMethod("onLinkIntercepted", mapOf("url" to url))
    }

    override fun onDestroy() {
        if (SafeLinkNotificationService.methodChannel === bridgeChannel) {
            SafeLinkNotificationService.methodChannel = null
        }
        bridgeChannel = null
        super.onDestroy()
    }
}
