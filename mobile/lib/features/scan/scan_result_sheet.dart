import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/theme.dart';
import '../../l10n/app_strings.dart';
import 'scan_outcome.dart';
import 'widgets/risk_breakdown.dart';
import 'widgets/verdict_card.dart';

/// The scan result sheet.
///
/// Structure, in the order a worried user needs it:
///   1. The verdict, full-bleed and unmissable.
///   2. The URL that was actually checked, so they can see we looked at the
///      right thing (and see the real destination of a shortener).
///   3. The evidence, in plain language.
///   4. Actions: report, or get help from the NTC.
class ScanResultSheet extends ConsumerWidget {
  const ScanResultSheet({super.key, required this.outcome});

  final ScanOutcome outcome;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final local = outcome.local;

    return DraggableScrollableSheet(
      initialChildSize: 0.85,
      minChildSize: 0.5,
      maxChildSize: 0.95,
      expand: false,
      builder: (context, scrollController) {
        return Column(
          children: [
            // Full-bleed hero: not a card among cards.
            VerdictCard(
              verdict: outcome.effectiveVerdict,
              score: outcome.effectiveScore,
              institution: outcome.allowlistedInstitution,
              brandImpersonated: local.breakdown.brandImpersonated,
              cloudPending: outcome.isEscalating,
              showScore: kDebugMode,
            ),
            Expanded(
              child: ListView(
                controller: scrollController,
                padding: const EdgeInsets.fromLTRB(20, 20, 20, 32),
                children: [
                  _UrlCard(outcome: outcome),
                  if (outcome.inputError != null) ...[
                    const SizedBox(height: 12),
                    _InputErrorNote(message: outcome.inputError!),
                  ] else if (outcome.remoteError != null) ...[
                    const SizedBox(height: 12),
                    _CloudFallbackNote(message: outcome.remoteError!),
                  ],
                  const SizedBox(height: 24),
                  RiskBreakdown(
                    signals: outcome.evidenceSignals,
                    reasons: const [],
                    showWeights: kDebugMode,
                  ),
                  const SizedBox(height: 24),
                  _Actions(outcome: outcome),
                  if (kDebugMode) ...[
                    const SizedBox(height: 16),
                    _ScanMeta(outcome: outcome),
                  ],
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

class _UrlCard extends StatelessWidget {
  const _UrlCard({required this.outcome});

  final ScanOutcome outcome;

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final scheme = Theme.of(context).colorScheme;
    final shown = outcome.finalUrl ?? outcome.url ?? '';
    final redirected =
        outcome.finalUrl != null && outcome.finalUrl != outcome.url;

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: scheme.surface,
        borderRadius: BorderRadius.circular(AppTheme.radiusSmall),
        border: Border.all(color: scheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            redirected ? strings.realDestination : strings.linkChecked,
            style: TextStyle(
              fontSize: 12,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.2,
              color: scheme.onSurfaceVariant,
            ),
          ),
          const SizedBox(height: 6),
          SelectableText(
            shown,
            style: TextStyle(
              fontSize: 14,
              fontFamily: 'monospace',
              height: 1.4,
              color: scheme.onSurface,
            ),
          ),
          if (redirected) ...[
            const SizedBox(height: 8),
            Text(
              strings.shortenedFrom(outcome.url ?? ''),
              style: TextStyle(fontSize: 12, color: scheme.onSurfaceVariant),
            ),
          ],
        ],
      ),
    );
  }
}

class _InputErrorNote extends StatelessWidget {
  const _InputErrorNote({required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final neutral = AppTheme.signals(context).neutral;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: neutral.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(AppTheme.radiusSmall),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.link_off, size: 18, color: neutral),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              // The parser message is English and technical; keep it for
              // developers and show users the plain, localised sentence.
              kDebugMode ? '${strings.invalidInput} $message' : strings.invalidInput,
              style: const TextStyle(fontSize: 13, height: 1.4),
            ),
          ),
        ],
      ),
    );
  }
}

class _CloudFallbackNote extends StatelessWidget {
  const _CloudFallbackNote({required this.message});

  final String message;

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final neutral = AppTheme.signals(context).neutral;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: neutral.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(AppTheme.radiusSmall),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(Icons.cloud_off, size: 18, color: neutral),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              // The raw error is English and technical; keep it for developers
              // and show users only the plain, localised sentence.
              kDebugMode ? '${strings.cloudFallback} $message' : strings.cloudFallback,
              style: const TextStyle(fontSize: 13, height: 1.4),
            ),
          ),
        ],
      ),
    );
  }
}

class _Actions extends ConsumerWidget {
  const _Actions({required this.outcome});

  final ScanOutcome outcome;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final strings = AppStrings.of(context);
    final verdict = outcome.effectiveVerdict;
    final isRisky = verdict != Verdict.safe;

    return Column(
      children: [
        if (isRisky) ...[
          FilledButton.icon(
            onPressed: () => _report(context),
            icon: const Icon(Icons.flag_outlined),
            label: Text(strings.reportScam),
            style: FilledButton.styleFrom(
              backgroundColor: AppTheme.signals(context).dangerous,
            ),
          ),
          const SizedBox(height: 10),
          OutlinedButton.icon(
            onPressed: () => _openNtc(context),
            icon: const Icon(Icons.support_agent),
            label: Text(strings.getHelpNtc),
          ),
        ] else
          FilledButton.icon(
            onPressed: () => Navigator.of(context).pop(),
            icon: const Icon(Icons.check),
            label: Text(strings.done),
          ),
      ],
    );
  }

  Future<void> _report(BuildContext context) async {
    final navigator = Navigator.of(context);
    final url = outcome.url;
    navigator.pop();
    // The report screen takes the flagged URL so the user does not retype it.
    navigator.pushNamed('/report', arguments: url);
  }

  Future<void> _openNtc(BuildContext context) async {
    final strings = AppStrings.of(context);
    final uri = Uri.parse('tel:1555');
    if (await canLaunchUrl(uri)) {
      await launchUrl(uri);
    } else if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(strings.ntcDialFallback)),
      );
    }
  }
}

/// Debug-only scan telemetry. Never shown to a user.
class _ScanMeta extends StatelessWidget {
  const _ScanMeta({required this.outcome});

  final ScanOutcome outcome;

  @override
  Widget build(BuildContext context) {
    final local = outcome.local;
    final remote = outcome.remote;

    final parts = <String>[
      'device ${(local.elapsedMicros / 1000).toStringAsFixed(1)} ms',
    ];
    if (remote != null) {
      parts.add('cloud ${remote.elapsedMs} ms');
      if (remote.intelChecked) parts.add('intel');
      if (remote.cacheHit) parts.add('cached');
    }

    return Text(
      '[debug] ${parts.join(' · ')}',
      textAlign: TextAlign.center,
      style: TextStyle(
        fontSize: 13,
        color: Theme.of(context).colorScheme.onSurfaceVariant,
      ),
    );
  }
}

/// Show the result sheet as a modal bottom sheet.
Future<void> showScanResultSheet(
  BuildContext context,
  ScanOutcome outcome,
) {
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    backgroundColor: Theme.of(context).colorScheme.surface,
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(
        top: Radius.circular(AppTheme.radiusSheet),
      ),
    ),
    builder: (_) => ScanResultSheet(outcome: outcome),
  );
}
