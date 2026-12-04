import 'package:flutter/material.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../../../core/theme.dart';
import '../../../l10n/app_strings.dart';

/// The evidence behind the verdict, as plain-language chips.
///
/// The engine's numeric weights are deliberately not shown to users: a scared
/// person should not be doing arithmetic. Chips read as "what we saw", ranked
/// strongest first. Weights appear only when [showWeights] is set (debug).
class RiskBreakdown extends StatelessWidget {
  const RiskBreakdown({
    super.key,
    required this.signals,
    required this.reasons,
    this.showWeights = false,
  });

  final List<Signal> signals;
  final List<String> reasons;
  final bool showWeights;

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final chips = _chips(strings);
    if (chips.isEmpty) return const SizedBox.shrink();

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(strings.whyHeading, style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 12),
        Wrap(spacing: 8, runSpacing: 8, children: chips),
      ],
    );
  }

  List<Widget> _chips(AppStrings strings) {
    if (signals.isNotEmpty) {
      return signals
          .map(
            (s) => _EvidenceChip(
              // A negative weight is a trust credit, not a risk.
              label: strings.signalLabel(
                s.code,
                brand: s.brand,
                fallback: s.reason,
              ),
              severity: s.severity,
              credit: s.weight < 0,
              weight: showWeights ? s.weight : null,
              trustedLabel: strings.trusted,
            ),
          )
          .toList(growable: false);
    }
    return reasons
        .map((r) => _EvidenceChip(label: r, severity: Severity.medium))
        .toList(growable: false);
  }
}

class _EvidenceChip extends StatelessWidget {
  const _EvidenceChip({
    required this.label,
    required this.severity,
    this.credit = false,
    this.weight,
    this.trustedLabel = 'trusted',
  });

  final String label;
  final Severity severity;
  final bool credit;
  final int? weight;
  final String trustedLabel;

  @override
  Widget build(BuildContext context) {
    final signals = AppTheme.signals(context);
    final color = credit ? signals.safe : AppTheme.forSeverity(context, severity);

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(AppTheme.radiusChip),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 8),
          Text(
            label,
            style: TextStyle(
              fontSize: 14,
              fontWeight: FontWeight.w600,
              color: Theme.of(context).colorScheme.onSurface,
            ),
          ),
          if (weight != null && weight != 0) ...[
            const SizedBox(width: 8),
            Text(
              credit ? trustedLabel : '+$weight',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: color,
              ),
            ),
          ],
        ],
      ),
    );
  }
}
