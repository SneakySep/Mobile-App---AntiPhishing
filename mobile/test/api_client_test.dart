import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:safelink_detection/safelink_detection.dart';
import 'package:safelink_ph/data/api_client.dart';

/// Error-mapping tests for the API client.
///
/// These exist because a raw decoding failure (FormatException/TypeError)
/// escaping the client would bypass the callers' `on ApiException` handlers and
/// wedge the UI. Every failure mode must surface as an [ApiException].
void main() {
  ApiClient apiWith(
    Future<http.Response> Function(http.Request request) handler,
  ) =>
      ApiClient(
        client: MockClient(handler),
        baseUrl: 'https://api.test',
      );

  group('ApiClient', () {
    test('parses a well-formed scan response', () async {
      final api = apiWith(
        (_) async => http.Response(
          '{"url":"https://gcash.com","final_url":"https://gcash.com/",'
          '"final_domain":"gcash.com","verdict":"SAFE","risk_score":0,'
          '"reasons":[],"signals":[]}',
          200,
        ),
      );

      final result = await api.scanUrl('https://gcash.com');
      expect(result.verdict, Verdict.safe);
      expect(result.riskScore, 0);
    });

    test('an empty success body raises ApiException, not FormatException',
        () async {
      final api = apiWith((_) async => http.Response('', 204));
      await expectLater(api.scanUrl('https://x'), throwsA(isA<ApiException>()));
    });

    test('a JSON array body raises ApiException', () async {
      final api = apiWith((_) async => http.Response('[]', 200));
      await expectLater(api.scanUrl('https://x'), throwsA(isA<ApiException>()));
    });

    test('surfaces the backend error message', () async {
      final api = apiWith(
        (_) async => http.Response(
          '{"error":{"code":"invalid_url","message":"Nope"}}',
          422,
        ),
      );
      await expectLater(
        api.scanUrl('https://x'),
        throwsA(
          isA<ApiException>().having((e) => e.message, 'message', 'Nope'),
        ),
      );
    });

    test('maps a FastAPI detail field', () async {
      final api = apiWith(
        (_) async => http.Response('{"detail":"Bad URL"}', 422),
      );
      await expectLater(
        api.scanUrl('https://x'),
        throwsA(
          isA<ApiException>().having((e) => e.message, 'message', 'Bad URL'),
        ),
      );
    });

    test('a non-JSON error body keeps a generic message', () async {
      final api = apiWith(
        (_) async => http.Response('<html>502 Bad Gateway</html>', 502),
      );
      await expectLater(
        api.scanUrl('https://x'),
        throwsA(
          isA<ApiException>().having((e) => e.statusCode, 'statusCode', 502),
        ),
      );
    });

    test('a transport failure becomes an ApiException', () async {
      final api = apiWith(
        (_) async => throw http.ClientException('connection refused'),
      );
      await expectLater(api.scanUrl('https://x'), throwsA(isA<ApiException>()));
    });
  });
}
