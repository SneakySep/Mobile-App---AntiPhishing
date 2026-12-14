/// HTTP client for the SafeLink PH backend.
///
/// The single most important property of this class: [scan] sends **only** the
/// URL. There is no parameter for message text, and the request body is built
/// from an explicit allowlist of fields. A future refactor cannot accidentally
/// start leaking message content, because there is nowhere to put it.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../core/config.dart';
import 'models/scan_response.dart';

class ApiException implements Exception {
  const ApiException(this.message, {this.statusCode});

  final String message;
  final int? statusCode;

  @override
  String toString() => 'ApiException($statusCode): $message';
}

class ApiClient {
  ApiClient({http.Client? client, String? baseUrl})
      : _client = client ?? http.Client(),
        _baseUrl = baseUrl ?? AppConfig.apiBaseUrl;

  final http.Client _client;
  final String _baseUrl;

  /// Analyse a URL in the cloud.
  ///
  /// [urgencyHits] are the on-device urgency phrases, which corroborate the
  /// verdict. They are phrase fragments, never the message body.
  Future<RemoteScanResult> scanUrl(
    String url, {
    List<String> urgencyHits = const [],
    String? clientVerdict,
    String platform = 'unknown',
  }) async {
    final body = <String, dynamic>{
      'url': url,
      'platform': platform,
    };
    if (urgencyHits.isNotEmpty) {
      body['urgency_hits'] = urgencyHits.take(8).toList();
    }
    if (clientVerdict != null) {
      body['client_verdict'] = clientVerdict;
    }

    final response = await _post('/api/v1/scan', body);
    return RemoteScanResult.fromJson(response);
  }

  /// Report a scam URL or sender ID.
  Future<ReportResponse> report({
    String? url,
    String? senderId,
    String? brandTargeted,
    String category = 'smishing',
    String? description,
  }) async {
    final body = <String, dynamic>{'category': category};
    if (url != null) body['url'] = url;
    if (senderId != null) body['sender_id'] = senderId;
    if (brandTargeted != null) body['brand_targeted'] = brandTargeted;
    if (description != null) body['description'] = description;

    final response = await _post('/api/v1/report', body);
    return ReportResponse.fromJson(response);
  }

  Future<Map<String, dynamic>> _post(
    String path,
    Map<String, dynamic> body,
  ) async {
    final uri = Uri.parse('$_baseUrl$path');

    final http.Response response;
    try {
      response = await _client
          .post(
            uri,
            headers: const {'content-type': 'application/json'},
            body: jsonEncode(body),
          )
          .timeout(AppConfig.apiTimeout);
    } on TimeoutException {
      throw const ApiException('The check timed out. Please try again.');
    } on http.ClientException catch (e) {
      throw ApiException('Could not reach SafeLink PH: ${e.message}');
    }

    // Decode defensively. The backend body is not guaranteed to be a JSON
    // object: a proxy error page, an empty 204, or a bare array all reach here.
    // A raw FormatException/TypeError escaping this method would bypass the
    // callers' `on ApiException` handlers and wedge the UI, so every decoding
    // failure is normalised into an ApiException below.
    final decoded = _tryDecode(response.body);

    if (response.statusCode >= 200 && response.statusCode < 300) {
      if (decoded is Map<String, dynamic>) return decoded;
      throw ApiException(
        'Unexpected response from the server (${response.statusCode}).',
        statusCode: response.statusCode,
      );
    }

    // Surface the backend's own error message when it gave one.
    String message = 'Request failed (${response.statusCode}).';
    if (decoded is Map) {
      final error = decoded['error'];
      if (error is Map && error['message'] is String) {
        message = error['message'] as String;
      } else if (decoded['detail'] is String) {
        message = decoded['detail'] as String;
      }
    }
    throw ApiException(message, statusCode: response.statusCode);
  }

  /// Best-effort JSON decode: returns null instead of throwing on an empty or
  /// non-JSON body.
  Object? _tryDecode(String body) {
    if (body.trim().isEmpty) return null;
    try {
      return jsonDecode(body);
    } on FormatException {
      return null;
    }
  }

  void dispose() => _client.close();
}
