/// The result of a scan, local and (optionally) cloud, merged for display.
library;

import 'package:safelink_detection/safelink_detection.dart';

import '../../data/models/scan_response.dart';

/// A scan that has been performed and is ready to display.
class ScanOutcome {
  const ScanOutcome({
    required this.local,
    this.remote,
    this.remoteError,
    this.inputError,
    this.isEscalating = false,
  });

  /// The on-device result. Always present.
  final ScanResult local;

  /// The cloud result, when escalation happened and succeeded.
  final RemoteScanResult? remote;

  /// Set when escalation was attempted and failed. The UI degrades to local.
  final String? remoteError;

  /// Set when the input was not a scannable http(s) URL at all (e.g. the user
  /// pasted `javascript:…`). Distinct from [remoteError]: nothing was analysed,
  /// so the UI must not describe it as a cloud failure.
  final String? inputError;

  /// True while the cloud call is in flight.
  final bool isEscalating;

  /// The verdict to show the user: the worse of the two engines.
  ///
  /// If the cloud says DANGEROUS and the phone said SAFE, the user must see
  /// DANGEROUS. Never downgrade on the basis of the weaker signal.
  Verdict get effectiveVerdict {
    final localVerdict = local.verdict;
    final remoteVerdict = remote?.verdict;
    if (remoteVerdict == null) return localVerdict;
    if (remoteVerdict.index > localVerdict.index) return remoteVerdict;
    return localVerdict;
  }

  int get effectiveScore {
    final remoteScore = remote?.riskScore;
    if (remoteScore == null) return local.score;
    return remoteScore > local.score ? remoteScore : local.score;
  }

  /// Reasons from both engines, cloud first (it has more evidence), deduped.
  List<String> get reasons {
    final out = <String>[];
    for (final reason in remote?.reasons ?? const <String>[]) {
      if (!out.contains(reason)) out.add(reason);
    }
    for (final reason in local.reasons) {
      if (!out.contains(reason)) out.add(reason);
    }
    return out;
  }

  /// On-device signals plus any cloud signals the device did not already find,
  /// as [Signal]s so the chip layer can localise them by code. Codes are stable
  /// API surface on both engines, so this is what makes the cloud evidence
  /// render in Taglish instead of the backend's English reason strings.
  List<Signal> get evidenceSignals {
    final out = <Signal>[];
    final seen = <String>{};

    for (final signal in local.breakdown.signals) {
      out.add(signal);
      if (signal.code.isNotEmpty) seen.add(signal.code);
    }

    final remoteSignals = remote?.signals ?? const <CloudSignal>[];
    if (remoteSignals.isNotEmpty) {
      for (final cloud in remoteSignals) {
        if (cloud.code.isNotEmpty && seen.contains(cloud.code)) continue;
        out.add(
          Signal(
            code: cloud.code,
            weight: cloud.weight,
            reason: cloud.reason,
            severity: Severity.fromWire(cloud.severity),
            category: SignalCategory.fromWire(cloud.category),
            brand: cloud.brand,
          ),
        );
        if (cloud.code.isNotEmpty) seen.add(cloud.code);
      }
    } else {
      // Older backend, or a response with no structured signals: fall back to
      // the flat English reasons rather than showing nothing.
      for (final reason in remote?.reasons ?? const <String>[]) {
        out.add(Signal(code: '', weight: 0, reason: reason));
      }
    }

    return out;
  }

  String? get url => remote?.url ?? local.primaryUrl;
  String? get finalUrl => remote?.finalUrl;
  String? get allowlistedInstitution =>
      remote?.allowlistedInstitution ?? local.breakdown.allowlistedInstitution;
}
