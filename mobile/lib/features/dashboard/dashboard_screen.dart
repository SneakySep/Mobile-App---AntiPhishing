import 'dart:async';

import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/providers.dart';
import '../../core/theme.dart';
import '../../data/models/scan_source.dart';
import '../../l10n/app_strings.dart';
import '../../platform/native_bridge.dart';
import '../qr/qr_scanner_screen.dart';
import '../scan/scan_outcome.dart';
import '../scan/scan_result_sheet.dart';
import 'widgets/shield_status_card.dart';

/// The home screen: protection status, then one primary action.
class DashboardScreen extends ConsumerStatefulWidget {
  const DashboardScreen({super.key});

  @override
  ConsumerState<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends ConsumerState<DashboardScreen> {
  final _controller = TextEditingController();
  bool _busy = false;
  StreamSubscription<BridgeEvent>? _bridgeSub;

  /// A link that arrived while a scan was already running. Processed as soon as
  /// the current scan finishes, so a warning is never silently dropped.
  String? _queuedUrl;

  @override
  void initState() {
    super.initState();
    final bridge = ref.read(nativeBridgeProvider);
    _bridgeSub = bridge.events.listen((event) => _scanUri(event.url));
    WidgetsBinding.instance.addPostFrameCallback((_) => _drainPendingUrl());
  }

  @override
  void dispose() {
    _bridgeSub?.cancel();
    _controller.dispose();
    super.dispose();
  }

  /// Consume a link Android intercepted while the app was starting or dead.
  Future<void> _drainPendingUrl() async {
    final url = await ref.read(nativeBridgeProvider).takePendingUrl();
    if (url == null || url.isEmpty || !mounted) return;
    await _scanUri(url);
  }

  /// Scan a URL that arrived from outside the paste box (link interception).
  Future<void> _scanUri(String url) async {
    if (!mounted) return;
    if (_busy) {
      // A second link arrived mid-scan. Queue it rather than dropping it.
      _queuedUrl = url;
      return;
    }
    setState(() => _busy = true);

    ScanOutcome? outcome;
    try {
      await ref
          .read(scanControllerProvider.notifier)
          .scanUrl(url, source: ScanSource.share);
      if (!mounted) return;
      await ref.read(historyProvider.notifier).refresh();
      outcome = ref.read(scanControllerProvider);
    } finally {
      // Clear the busy flag before the sheet opens, so the dashboard button is
      // not left showing a spinner underneath it.
      if (mounted) setState(() => _busy = false);
    }

    if (outcome != null && mounted) {
      await showScanResultSheet(context, outcome);
    }

    final queued = _queuedUrl;
    _queuedUrl = null;
    if (queued != null && mounted) {
      unawaited(_scanUri(queued));
    }
  }

  Future<void> _check() async {
    final text = _controller.text.trim();
    if (text.isEmpty) return;

    setState(() => _busy = true);

    ScanOutcome? outcome;
    try {
      await ref
          .read(scanControllerProvider.notifier)
          .scanText(text, source: ScanSource.manual);
      if (!mounted) return;
      await ref.read(historyProvider.notifier).refresh();
      outcome = ref.read(scanControllerProvider);
    } finally {
      if (mounted) setState(() => _busy = false);
    }

    if (outcome != null && mounted) {
      await showScanResultSheet(context, outcome);
    }
  }

  Future<void> _pasteFromClipboard() async {
    final strings = AppStrings.of(context);
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text;
    if (text == null || text.isEmpty) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(strings.nothingToPaste)),
      );
      return;
    }
    _controller.text = text;
  }

  Future<void> _openQr() async {
    final scanned = await Navigator.of(context).push<String>(
      MaterialPageRoute(builder: (_) => const QrScannerScreen()),
    );
    if (scanned == null || !mounted) return;
    await _scanUri(scanned);
  }

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);

    return Scaffold(
      appBar: AppBar(
        title: Text(strings.appName),
        actions: [
          IconButton(
            tooltip: strings.historyTooltip,
            icon: const Icon(Icons.history),
            onPressed: () => Navigator.of(context).pushNamed('/history'),
          ),
          IconButton(
            tooltip: strings.settingsTooltip,
            icon: const Icon(Icons.settings_outlined),
            onPressed: () => Navigator.of(context).pushNamed('/settings'),
          ),
          if (kDebugMode)
            IconButton(
              tooltip: strings.testUrlsTooltip,
              icon: const Icon(Icons.science_outlined),
              onPressed: () => Navigator.of(context).pushNamed('/test-urls'),
            ),
        ],
      ),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
          children: [
            const ShieldStatusCard(),
            const SizedBox(height: 24),
            Text(
              strings.checkHeading,
              style: Theme.of(context).textTheme.headlineSmall,
            ),
            const SizedBox(height: 6),
            Text(
              strings.checkIntro,
              style: TextStyle(
                fontSize: 15,
                height: 1.4,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 14),
            TextField(
              controller: _controller,
              maxLines: 5,
              minLines: 3,
              textInputAction: TextInputAction.newline,
              decoration: InputDecoration(
                suffixIcon: IconButton(
                  tooltip: strings.pasteTooltip,
                  icon: const Icon(Icons.content_paste),
                  onPressed: _pasteFromClipboard,
                ),
              ),
            ),
            const SizedBox(height: 12),
            FilledButton.icon(
              onPressed: _busy ? null : _check,
              icon: _busy
                  ? const SizedBox(
                      width: 18,
                      height: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Colors.white,
                      ),
                    )
                  : const Icon(Icons.shield_outlined),
              label: Text(_busy ? strings.checkingButton : strings.checkButton),
            ),
            const SizedBox(height: 4),
            Align(
              alignment: Alignment.center,
              child: TextButton.icon(
                onPressed: _busy ? null : _openQr,
                icon: const Icon(Icons.qr_code_scanner, size: 20),
                label: Text(strings.scanQrButton),
              ),
            ),
            const SizedBox(height: 20),
            _PrivacyNote(text: strings.privacyStatement),
          ],
        ),
      ),
    );
  }
}

class _PrivacyNote extends StatelessWidget {
  const _PrivacyNote({required this.text});

  final String text;

  @override
  Widget build(BuildContext context) {
    final safe = AppTheme.signals(context).safe;
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: safe.withValues(alpha: 0.07),
        borderRadius: BorderRadius.circular(AppTheme.radiusCard),
        border: Border.all(color: safe.withValues(alpha: 0.25)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.lock_outline, size: 18, color: safe),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              text,
              style: const TextStyle(fontSize: 13, height: 1.45),
            ),
          ),
        ],
      ),
    );
  }
}
