import 'package:flutter/material.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../../../core/theme.dart';
import '../../../l10n/app_strings.dart';

/// The verdict hero.
///
/// Full-bleed and flat: the signal colour fills the top of the sheet, the
/// verdict word is large, and the instruction is one line. This is the single
/// bold moment in the app; everything below it stays quiet.
class VerdictCard extends StatelessWidget {
  const VerdictCard({
    super.key,
    required this.verdict,
    required this.score,
    this.institution,
    this.brandImpersonated,
    this.cloudPending = false,
    this.showScore = false,
  });

  final Verdict verdict;
  final int score;
  final String? institution;
  final String? brandImpersonated;
  final bool cloudPending;

  /// Developer-facing score. Hidden in release; the number means nothing to a
  /// frightened user.
  final bool showScore;

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);
    final color = AppTheme.heroForVerdict(context, verdict);
    final reduceMotion = MediaQuery.maybeDisableAnimationsOf(context) ?? false;

    return Container(
      width: double.infinity,
      color: color,
      padding: const EdgeInsets.fromLTRB(20, 10, 20, 22),
      child: TweenAnimationBuilder<double>(
        // One orchestrated reveal: the verdict settles in, rather than each
        // element animating on its own. Skipped when the OS asks for less motion.
        tween: Tween(begin: 0, end: 1),
        duration: reduceMotion ? Duration.zero : const Duration(milliseconds: 420),
        curve: Curves.easeOutCubic,
        builder: (context, t, child) => Opacity(
          opacity: t,
          child: Transform.translate(
            offset: Offset(0, (1 - t) * 12),
            child: Transform.scale(
              scale: 0.98 + 0.02 * t,
              alignment: Alignment.topLeft,
              child: child,
            ),
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Center(
              child: Container(
                width: 40,
                height: 4,
                margin: const EdgeInsets.only(bottom: 18),
                decoration: BoxDecoration(
                  color: Colors.white.withValues(alpha: 0.45),
                  borderRadius: BorderRadius.circular(2),
                ),
              ),
            ),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  padding: const EdgeInsets.all(11),
                  decoration: BoxDecoration(
                    color: Colors.white.withValues(alpha: 0.18),
                    shape: BoxShape.circle,
                  ),
                  child: Icon(
                    AppTheme.iconForVerdict(verdict),
                    color: Colors.white,
                    size: 30,
                  ),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        _label(strings),
                        style: const TextStyle(
                          fontSize: 32,
                          fontWeight: FontWeight.w700,
                          height: 1.05,
                          color: Colors.white,
                        ),
                      ),
                      const SizedBox(height: 3),
                      Text(
                        _subtitle(strings),
                        style: TextStyle(
                          fontSize: 15,
                          fontWeight: FontWeight.w600,
                          color: Colors.white.withValues(alpha: 0.9),
                        ),
                      ),
                    ],
                  ),
                ),
                if (showScore) _ScoreBadge(score: score),
              ],
            ),
            const SizedBox(height: 16),
            Text(
              _guidance(strings),
              style: TextStyle(
                fontSize: 16,
                height: 1.4,
                color: Colors.white.withValues(alpha: 0.97),
              ),
            ),
            if (cloudPending) ...[
              const SizedBox(height: 16),
              Row(
                children: [
                  const SizedBox(
                    width: 14,
                    height: 14,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: Colors.white,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Text(
                    strings.checkingCloud,
                    style: TextStyle(
                      fontSize: 13,
                      color: Colors.white.withValues(alpha: 0.9),
                    ),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  String _label(AppStrings s) => switch (verdict) {
        Verdict.safe => s.verdictSafe,
        Verdict.suspicious => s.verdictSuspicious,
        Verdict.dangerous => s.verdictDangerous,
      };

  String _guidance(AppStrings s) => switch (verdict) {
        Verdict.safe => s.guidanceSafe,
        Verdict.suspicious => s.guidanceSuspicious,
        Verdict.dangerous => s.guidanceDangerous,
      };

  String _subtitle(AppStrings s) {
    if (institution != null) return s.verifiedAs(institution!);
    if (brandImpersonated != null) return s.pretendingToBe(brandImpersonated!);
    return switch (verdict) {
      Verdict.safe => s.subtitleNoSignals,
      Verdict.suspicious => s.subtitleUnverified,
      Verdict.dangerous => s.subtitleScamSignals,
    };
  }
}

class _ScoreBadge extends StatelessWidget {
  const _ScoreBadge({required this.score});

  final int score;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(
        color: Colors.white.withValues(alpha: 0.2),
        borderRadius: BorderRadius.circular(AppTheme.radiusChip),
        border: Border.all(color: Colors.white.withValues(alpha: 0.5)),
      ),
      child: Text(
        '$score',
        style: const TextStyle(
          color: Colors.white,
          fontWeight: FontWeight.w700,
          fontSize: 15,
        ),
      ),
    );
  }
}
