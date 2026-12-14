import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../../core/providers.dart';
import '../../core/theme.dart';
import '../../data/history_store.dart';
import '../../l10n/app_strings.dart';
import '../scan/scan_outcome.dart';
import '../scan/scan_result_sheet.dart';

/// Scan history: what was checked, when, and what we said.
///
/// Stored on device only. There is no sync, no account, and no server copy.
class HistoryScreen extends ConsumerWidget {
  const HistoryScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final strings = AppStrings.of(context);
    final history = ref.watch(historyProvider);

    return Scaffold(
      appBar: AppBar(
        title: Text(strings.historyTitle),
        actions: [
          IconButton(
            tooltip: strings.clearHistoryTooltip,
            icon: const Icon(Icons.delete_outline_rounded),
            onPressed: () => _confirmClear(context, ref),
          ),
        ],
      ),
      body: history.when(
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (e, _) => Center(child: Text(strings.couldNotLoadHistory('$e'))),
        data: (entries) {
          if (entries.isEmpty) return const _EmptyHistory();
          return _HistoryList(entries: entries, strings: strings);
        },
      ),
    );
  }

  Future<void> _confirmClear(BuildContext context, WidgetRef ref) async {
    final strings = AppStrings.of(context);
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(strings.clearHistoryTitle),
        content: Text(strings.clearHistoryBody),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(strings.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(strings.clear),
          ),
        ],
      ),
    );

    if (confirmed == true) {
      await ref.read(historyProvider.notifier).clear();
    }
  }
}

class _HistoryList extends StatelessWidget {
  const _HistoryList({required this.entries, required this.strings});

  final List<HistoryEntry> entries;
  final AppStrings strings;

  @override
  Widget build(BuildContext context) {
    final rows = <Widget>[];
    DateTime? lastDay;

    for (final entry in entries) {
      final day = DateTime(
        entry.scannedAt.year,
        entry.scannedAt.month,
        entry.scannedAt.day,
      );
      if (lastDay == null || day != lastDay) {
        rows.add(_DayHeader(day: day));
        lastDay = day;
      }
      rows.add(_HistoryTile(entry: entry, strings: strings));
    }

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
      children: rows,
    );
  }
}

class _DayHeader extends StatelessWidget {
  const _DayHeader({required this.day});

  final DateTime day;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(top: 12, bottom: 8),
      child: Text(
        MaterialLocalizations.of(context).formatMediumDate(day),
        style: TextStyle(
          fontSize: 13,
          fontWeight: FontWeight.w700,
          color: Theme.of(context).colorScheme.onSurfaceVariant,
        ),
      ),
    );
  }
}

class _HistoryTile extends ConsumerWidget {
  const _HistoryTile({required this.entry, required this.strings});

  final HistoryEntry entry;
  final AppStrings strings;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final verdict = Verdict.fromWire(entry.verdict);
    final color = AppTheme.forVerdict(context, verdict);
    final label = switch (verdict) {
      Verdict.safe => strings.verdictSafe,
      Verdict.suspicious => strings.verdictSuspicious,
      Verdict.dangerous => strings.verdictDangerous,
    };

    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Dismissible(
        key: ValueKey(entry.id),
        direction: DismissDirection.endToStart,
        onDismissed: (_) =>
            unawaited(ref.read(historyProvider.notifier).remove(entry.id)),
        background: Container(
          alignment: Alignment.centerRight,
          padding: const EdgeInsets.only(right: 20),
          decoration: BoxDecoration(
            color: AppTheme.signals(context).dangerous,
            borderRadius: BorderRadius.circular(AppTheme.radiusCard),
          ),
          child: const Icon(Icons.delete_outline, color: Colors.white),
        ),
        child: Material(
          color: Theme.of(context).colorScheme.surface,
          borderRadius: BorderRadius.circular(AppTheme.radiusCard),
          child: InkWell(
            borderRadius: BorderRadius.circular(AppTheme.radiusCard),
            onTap: () => showScanResultSheet(context, _outcomeFor(entry)),
            child: Container(
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(AppTheme.radiusCard),
                border: Border.all(color: color.withValues(alpha: 0.3)),
              ),
              child: IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    // Left rail: the verdict at a glance, without a full border.
                    Container(
                    width: 5,
                    decoration: BoxDecoration(
                      color: color,
                      borderRadius: const BorderRadius.horizontal(
                        left: Radius.circular(AppTheme.radiusCard),
                      ),
                    ),
                  ),
                  Expanded(
                    child: Padding(
                      padding: const EdgeInsets.all(14),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Icon(
                                AppTheme.iconForVerdict(verdict),
                                color: color,
                                size: 18,
                              ),
                              const SizedBox(width: 6),
                              Text(
                                label,
                                style: TextStyle(
                                  fontSize: 13,
                                  fontWeight: FontWeight.w700,
                                  color: color,
                                ),
                              ),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Text(
                                  MaterialLocalizations.of(context)
                                      .formatTimeOfDay(
                                    TimeOfDay.fromDateTime(entry.scannedAt),
                                  ),
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: Theme.of(context)
                                        .colorScheme
                                        .onSurfaceVariant,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 6),
                          Text(
                            entry.domain.isEmpty ? entry.url : entry.domain,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          if (entry.reasons.isNotEmpty) ...[
                            const SizedBox(height: 3),
                            Text(
                              entry.reasons.first,
                              maxLines: 2,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 13,
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                  ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  /// Rebuild a displayable outcome from a stored entry so tapping a row
  /// re-opens the same result sheet.
  ScanOutcome _outcomeFor(HistoryEntry entry) {
    final verdict = Verdict.fromWire(entry.verdict);
    final breakdown = ScoreBreakdown(
      score: entry.score,
      verdict: verdict,
      signals: [
        for (final reason in entry.reasons)
          Signal(code: '', weight: 0, reason: reason),
      ],
    );
    return ScanOutcome(
      local: ScanResult(
        breakdown: breakdown,
        primaryUrl: entry.url,
        allUrls: [entry.url],
        urgencyHits: const [],
        isTaglish: false,
        elapsedMicros: 0,
      ),
    );
  }
}

class _EmptyHistory extends StatelessWidget {
  const _EmptyHistory();

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(32),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(
              Icons.history_toggle_off,
              size: 56,
              color: Theme.of(context)
                  .colorScheme
                  .onSurfaceVariant
                  .withValues(alpha: 0.4),
            ),
            const SizedBox(height: 16),
            Text(
              strings.noChecks,
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 6),
            Text(
              strings.noChecksBody,
              textAlign: TextAlign.center,
              style: TextStyle(
                fontSize: 14,
                height: 1.4,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
