import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'core/config.dart';
import 'core/providers.dart';
import 'core/theme.dart';
import 'features/dashboard/dashboard_screen.dart';
import 'features/history/history_screen.dart';
import 'features/report/report_screen.dart';
import 'features/settings/settings_screen.dart';
import 'features/test_urls/test_urls_screen.dart';
import 'l10n/app_strings.dart';
import 'platform/native_bridge.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  AppConfig.verify();
  runApp(const ProviderScope(child: SafeLinkApp()));
}

class SafeLinkApp extends ConsumerWidget {
  const SafeLinkApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    // Constructing the provider registers the MethodChannel handler the
    // notification service calls into. This must happen before the first
    // notification arrives, not lazily from a screen that may never open.
    ref.watch(nativeBridgeProvider);

    return MaterialApp(
      onGenerateTitle: (context) => AppStrings.of(context).appName,
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      themeMode: ref.watch(themeModeProvider),
      localizationsDelegates: const [
        AppStrings.delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      supportedLocales: AppStrings.supportedLocales,
      home: const DashboardScreen(),
      routes: {
        '/history': (_) => const HistoryScreen(),
        '/settings': (_) => const SettingsScreen(),
        '/report': (context) => ReportScreen(
              prefilledUrl: ModalRoute.of(context)?.settings.arguments as String?,
            ),
        '/test-urls': (_) => const TestUrlsScreen(),
      },
    );
  }
}
