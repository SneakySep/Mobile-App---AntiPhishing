import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../../core/theme.dart';
import '../../../l10n/app_strings.dart';
import '../../../platform/native_bridge.dart';

/// The protection strip: the single most important permission in the app.
///
/// Android hides notification access three menus deep, so this is prominent,
/// says what it does in one sentence, and takes the user straight to the switch.
class ShieldStatusCard extends ConsumerStatefulWidget {
  const ShieldStatusCard({super.key});

  @override
  ConsumerState<ShieldStatusCard> createState() => _ShieldStatusCardState();
}

class _ShieldStatusCardState extends ConsumerState<ShieldStatusCard>
    with WidgetsBindingObserver {
  ShieldStatus _status = ShieldStatus.unsupported;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _refresh();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // The user may have just come back from system settings.
    if (state == AppLifecycleState.resumed) _refresh();
  }

  Future<void> _refresh() async {
    final status = await ref.read(nativeBridgeProvider).getShieldStatus();
    if (!mounted) return;
    setState(() {
      _status = status;
      _loading = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    if (_loading || !_status.isSupportedPlatform) {
      return const SizedBox.shrink();
    }

    final strings = AppStrings.of(context);
    final active = _status.active;
    final signals = AppTheme.signals(context);
    final color = active ? signals.safe : signals.suspicious;

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(AppTheme.radiusCard),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                active ? Icons.notifications_active : Icons.notifications_off,
                color: color,
                size: 24,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  active ? strings.shieldOnTitle : strings.shieldOffTitle,
                  style: TextStyle(
                    fontWeight: FontWeight.w700,
                    fontSize: 16,
                    color: color,
                  ),
                ),
              ),
              if (active) Icon(Icons.check_circle, color: color, size: 20),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            active ? strings.shieldOnBody : strings.shieldOffBody,
            style: const TextStyle(fontSize: 14, height: 1.4),
          ),
          if (!active) ...[
            const SizedBox(height: 12),
            FilledButton.tonal(
              onPressed: () async {
                final bridge = ref.read(nativeBridgeProvider);
                await bridge.requestNotificationPermission();
                await bridge.openNotificationSettings();
              },
              child: Text(strings.shieldEnable),
            ),
          ],
        ],
      ),
    );
  }
}
