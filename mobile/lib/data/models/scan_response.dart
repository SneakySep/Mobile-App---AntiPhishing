/// Data models mirroring the backend API contracts.
///
/// Kept hand-written rather than generated: the API surface is small and
/// stable, and a generated file would hide the fact that [RemoteScanResult] has
/// no field for message text — which is the privacy guarantee.
library;

import 'package:safelink_detection/safelink_detection.dart';

/// Response from `POST /api/v1/scan`.
class RemoteScanResult {
  const RemoteScanResult({
    required this.url,
    required this.finalUrl,
    required this.finalDomain,
    required this.verdict,
    required this.riskScore,
    required this.reasons,
    required this.signals,
    this.allowlistedInstitution,
    this.brandImpersonated,
    this.redirectChain = const [],
    this.cacheHit = false,
    this.deepAnalysis = false,
    this.intelChecked = false,
    this.elapsedMs = 0,
    this.ntcHotline = '1555',
    this.ntcReportUrl = 'https://ntc.gov.ph/consumer-complaints/',
  });

  final String url;
  final String finalUrl;
  final String finalDomain;
  final Verdict verdict;
  final int riskScore;
  final List<String> reasons;
  final List<CloudSignal> signals;
  final String? allowlistedInstitution;
  final String? brandImpersonated;
  final List<String> redirectChain;
  final bool cacheHit;
  final bool deepAnalysis;
  final bool intelChecked;
  final int elapsedMs;
  final String ntcHotline;
  final String ntcReportUrl;

  factory RemoteScanResult.fromJson(Map<String, dynamic> json) {
    return RemoteScanResult(
      url: json['url'] as String? ?? '',
      finalUrl: json['final_url'] as String? ?? '',
      finalDomain: json['final_domain'] as String? ?? '',
      verdict: Verdict.fromWire(json['verdict'] as String? ?? 'SAFE'),
      riskScore: (json['risk_score'] as num?)?.toInt() ?? 0,
      reasons: (json['reasons'] as List?)?.cast<String>() ?? const [],
      signals: (json['signals'] as List?)
              ?.map((e) => CloudSignal.fromJson(e as Map<String, dynamic>))
              .toList() ??
          const [],
      allowlistedInstitution: json['allowlisted_institution'] as String?,
      brandImpersonated: json['brand_impersonated'] as String?,
      redirectChain:
          (json['redirect_chain'] as List?)?.cast<String>() ?? const [],
      cacheHit: json['cache_hit'] as bool? ?? false,
      deepAnalysis: json['deep_analysis'] as bool? ?? false,
      intelChecked: json['intel_checked'] as bool? ?? false,
      elapsedMs: (json['elapsed_ms'] as num?)?.toInt() ?? 0,
      ntcHotline: json['ntc_hotline'] as String? ?? '1555',
      ntcReportUrl: json['ntc_report_url'] as String? ??
          'https://ntc.gov.ph/consumer-complaints/',
    );
  }
}

class CloudSignal {
  const CloudSignal({
    required this.code,
    required this.weight,
    required this.reason,
    required this.severity,
    required this.category,
    this.brand,
  });

  final String code;
  final int weight;
  final String reason;
  final String severity;
  final String category;
  final String? brand;

  factory CloudSignal.fromJson(Map<String, dynamic> json) => CloudSignal(
        code: json['code'] as String? ?? '',
        weight: (json['weight'] as num?)?.toInt() ?? 0,
        reason: json['reason'] as String? ?? '',
        severity: json['severity'] as String? ?? 'medium',
        category: json['category'] as String? ?? 'lexical',
        brand: json['brand'] as String?,
      );
}

/// Response from `POST /api/v1/report`.
class ReportResponse {
  const ReportResponse({
    required this.reportId,
    required this.status,
    required this.message,
  });

  final String reportId;
  final String status;
  final String message;

  factory ReportResponse.fromJson(Map<String, dynamic> json) => ReportResponse(
        reportId: json['report_id'] as String? ?? '',
        status: json['status'] as String? ?? 'pending',
        message: json['message'] as String? ?? 'Report received.',
      );
}
