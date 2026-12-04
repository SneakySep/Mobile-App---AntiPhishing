package ph.safelink.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationCompat
import io.flutter.plugin.common.MethodChannel

/**
 * Watches incoming notifications from SMS and messaging apps, extracts URLs,
 * and raises a high-priority warning when a link looks dangerous.
 *
 * Privacy contract, enforced by construction:
 *   * Notification text is read into memory, scanned, and discarded.
 *   * Nothing is written to disk. Nothing is logged beyond a package name and
 *     a verdict code.
 *   * Only the extracted URL is ever handed to Dart, and Dart only sends it to
 *     the backend when a cloud check is warranted.
 *
 * The service is deliberately conservative about which packages it reads. A
 * notification listener can see everything, so it opts in to a specific list
 * rather than scanning every notification on the device.
 */
class SafeLinkNotificationService : NotificationListenerService() {

    companion object {
        private const val TAG = "SafeLinkNotif"

        /** Channel for the warning the user actually sees. */
        const val CHANNEL_WARNINGS = "safelink_warnings"

        /** Channel for the persistent "shield is on" notification. */
        const val CHANNEL_STATUS = "safelink_status"

        private const val WARNING_NOTIFICATION_ID = 41001
        private const val STATUS_NOTIFICATION_ID = 41000

        /**
         * Packages whose notifications are inspected. Messaging and SMS apps
         * where smishing actually arrives.
         */
        private val WATCHED_PACKAGES = setOf(
            "com.google.android.apps.messaging",   // Google Messages
            "com.android.mms",                     // AOSP Messaging
            "com.samsung.android.messaging",       // Samsung Messages
            "com.samsung.android.mm1",             // Samsung (older)
            "com.viber.voip",                      // Viber
            "com.whatsapp",                        // WhatsApp
            "com.whatsapp.w4b",                    // WhatsApp Business
            "org.telegram.messenger",              // Telegram
            "com.facebook.orca",                   // Messenger
            "com.facebook.mlite",                  // Messenger Lite
            "com.instagram.android",               // Instagram DMs
            "com.globe.gcash.android",             // GCash in-app messages
            "com.paymaya",                         // Maya in-app messages
        )

        /**
         * Bridge back into Flutter. Set by MainActivity when the engine is
         * attached; null when the app process is not alive, in which case the
         * service falls back to a local lexical check.
         */
        @Volatile
        var methodChannel: MethodChannel? = null

        @Volatile
        var isListening: Boolean = false
    }

    override fun onCreate() {
        super.onCreate()
        createChannels()
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        isListening = true
        Log.i(TAG, "Notification listener connected")
    }

    override fun onListenerDisconnected() {
        isListening = false
        Log.i(TAG, "Notification listener disconnected")
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn?.notification ?: return
        val packageName = sbn.packageName ?: return

        // Only inspect apps where smishing actually arrives.
        if (packageName !in WATCHED_PACKAGES) return

        // Ignore our own notifications, and ongoing/group-summary noise.
        if (packageName == this.packageName) return
        if (notification.flags and Notification.FLAG_GROUP_SUMMARY != 0) return

        val text = extractText(notification) ?: return
        if (text.isBlank()) return

        val urls = UrlExtractor.extract(text)
        if (urls.isEmpty()) return

        // The message body is no longer needed once URLs are out of it.
        handleUrls(packageName, urls)
    }

    /**
     * Pull the text content out of a notification, bounded so a pathological
     * notification cannot blow up memory.
     */
    private fun extractText(notification: Notification): String? {
        val extras = notification.extras ?: return null
        val builder = StringBuilder()

        listOf(
            Notification.EXTRA_TITLE,
            Notification.EXTRA_TEXT,
            Notification.EXTRA_BIG_TEXT,
            Notification.EXTRA_SUB_TEXT,
            Notification.EXTRA_SUMMARY_TEXT,
        ).forEach { key ->
            val value = extras.getCharSequence(key)?.toString()
            if (!value.isNullOrBlank()) {
                builder.append(value).append('\n')
                if (builder.length > 4000) return builder.toString()
            }
        }

        // MessagingStyle carries the actual conversation lines.
        val messages = extras.getParcelableArray(Notification.EXTRA_MESSAGES)
        messages?.forEach { parcelable ->
            val bundle = parcelable as? android.os.Bundle ?: return@forEach
            val line = bundle.getCharSequence("text")?.toString()
            if (!line.isNullOrBlank()) {
                builder.append(line).append('\n')
            }
        }

        return builder.toString().take(4000).ifBlank { null }
    }

    private fun handleUrls(packageName: String, urls: List<String>) {
        val channel = methodChannel

        if (channel == null) {
            // App process is not alive: fall back to the local lexical check so
            // an obvious scam still warns. No network, no Dart.
            fallbackToLocal(urls)
            return
        }

        channel.invokeMethod(
            "scanNotificationUrls",
            mapOf(
                "package" to packageName,
                "urls" to urls,
            ),
            object : MethodChannel.Result {
                override fun success(result: Any?) {
                    val map = result as? Map<*, *>
                    val verdict = map?.get("verdict") as? String
                    if (verdict == null) {
                        // The Dart handler is registered but answered with the
                        // wrong shape. Do not silently drop the warning.
                        fallbackToLocal(urls)
                        return
                    }
                    if (verdict == "SAFE") return

                    val reason = map["reason"] as? String ?: "This link looks unsafe."
                    val url = map["url"] as? String ?: urls.firstOrNull() ?: return
                    showWarning(reason, url)
                }

                override fun error(code: String, message: String?, details: Any?) {
                    Log.w(TAG, "Scan failed: $code $message")
                    fallbackToLocal(urls)
                }

                override fun notImplemented() {
                    // This is the failure mode when the app process is alive but
                    // the Dart bridge was never initialised. A local check is far
                    // better than showing nothing.
                    Log.w(TAG, "scanNotificationUrls not implemented; using local triage")
                    fallbackToLocal(urls)
                }
            },
        )
    }

    /// Offline last resort when Dart cannot answer. Deliberately narrow.
    private fun fallbackToLocal(urls: List<String>) {
        val verdict = LocalHeuristics.quickVerdict(urls) ?: return
        showWarning(verdict.reason, verdict.url)
    }

    private fun showWarning(reason: String, url: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        val openApp = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("safelink_flagged_url", url)
        }
        val pending = PendingIntent.getActivity(
            this,
            url.hashCode(),
            openApp,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(this, CHANNEL_WARNINGS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Unsafe link detected")
            .setContentText(reason)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$reason\n\nDo not tap the link in that message."))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()

        manager.notify(WARNING_NOTIFICATION_ID, notification)
    }

    private fun createChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_WARNINGS,
                "Link warnings",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "Warns you when a message contains a dangerous link."
                enableVibration(true)
            },
        )

        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_STATUS,
                "Shield status",
                NotificationManager.IMPORTANCE_MIN,
            ).apply {
                description = "Shows whether the notification shield is running."
            },
        )
    }
}
