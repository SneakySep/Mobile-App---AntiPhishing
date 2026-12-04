# Flutter wrapper
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }

# The notification listener is referenced from the manifest by name, so R8 must
# not strip or rename it.
-keep class ph.safelink.app.SafeLinkNotificationService { *; }
-keep class ph.safelink.app.MainActivity { *; }
-keep class ph.safelink.app.UrlExtractor { *; }
-keep class ph.safelink.app.LocalHeuristics { *; }
