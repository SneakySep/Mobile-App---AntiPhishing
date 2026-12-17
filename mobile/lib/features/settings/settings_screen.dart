import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../../core/providers.dart';
import '../../core/theme.dart';
import '../../l10n/app_strings.dart';
import '../../platform/native_bridge.dart';

class SettingsScreen extends ConsumerStatefulWidget {
  const SettingsScreen({super.key});

  @override
  ConsumerState<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends ConsumerState<SettingsScreen> {
  ShieldStatus _shield = ShieldStatus.unsupported;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final status = await ref.read(nativeBridgeProvider).getShieldStatus();
    if (!mounted) return;
    setState(() => _shield = status);
  }

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final cloudEnabled = ref.watch(cloudEnabledProvider);
    final themeMode = ref.watch(themeModeProvider);

    return Scaffold(
      appBar: AppBar(title: Text(strings.settingsTitle)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          _SectionHeader(strings.protectionSection),
          SwitchListTile(
            value: cloudEnabled,
            onChanged: (v) =>
                ref.read(settingsProvider.notifier).setCloudEnabled(v),
            title: Text(strings.cloudToggleTitle),
            subtitle: Text(strings.cloudToggleSub),
            contentPadding: EdgeInsets.zero,
          ),
          if (_shield.isSupportedPlatform)
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(
                _shield.active
                    ? Icons.notifications_active
                    : Icons.notifications_off,
                color: _shield.active
                    ? AppTheme.signals(context).safe
                    : AppTheme.signals(context).suspicious,
              ),
              title: Text(strings.linkShield),
              subtitle: Text(
                _shield.active ? strings.shieldOnSub : strings.shieldOffSub,
              ),
              trailing: const Icon(Icons.chevron_right),
              onTap: () async {
                final bridge = ref.read(nativeBridgeProvider);
                await bridge.requestNotificationPermission();
                await bridge.openNotificationSettings();
              },
            ),
          const Divider(height: 32),
          _SectionHeader(strings.appearanceTitle),
          const SizedBox(height: 8),
          SegmentedButton<ThemeMode>(
            showSelectedIcon: false,
            segments: [
              ButtonSegment(
                value: ThemeMode.system,
                label: Text(strings.themeSystem),
              ),
              ButtonSegment(
                value: ThemeMode.light,
                label: Text(strings.themeLight),
              ),
              ButtonSegment(
                value: ThemeMode.dark,
                label: Text(strings.themeDark),
              ),
            ],
            selected: {themeMode},
            onSelectionChanged: (selection) => ref
                .read(settingsProvider.notifier)
                .setThemeMode(selection.first),
          ),
          const Divider(height: 32),
          _SectionHeader(strings.aboutSection),
          ListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.dataVersion),
            subtitle: const Text(kIntelVersion),
          ),
          ListTile(
            contentPadding: EdgeInsets.zero,
            title: Text(strings.ntcHotline),
            subtitle: Text(strings.ntcHotlineValue),
          ),
          const Divider(height: 32),
          _SectionHeader(strings.privacySection),
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: Text(
              strings.privacyStatement,
              style: const TextStyle(fontSize: 14, height: 1.5),
            ),
          ),
          const SizedBox(height: 8),
          Text(
            strings.historyLocalNote,
            style: TextStyle(
              fontSize: 14,
              height: 1.5,
              color: Theme.of(context).colorScheme.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionHeader extends StatelessWidget {
  const _SectionHeader(this.title);

  final String title;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Text(
        title,
        style: TextStyle(
          fontSize: 13,
          fontWeight: FontWeight.w700,
          color: Theme.of(context).colorScheme.onSurfaceVariant,
        ),
      ),
    );
  }
}
