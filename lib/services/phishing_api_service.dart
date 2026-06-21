import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;

import '../config/api_config.dart';
import '../models/detection_result.dart';

/// Typed error thrown when the phishing API cannot be reached or returns an
/// unexpected response. Lets the UI render a clear message instead of a
/// raw stack trace.
class PhishingApiException implements Exception {
  final String message;
  PhishingApiException(this.message);

  @override
  String toString() => 'PhishingApiException: $message';
}

/// Thin HTTP client for the FastAPI phishing detection backend.
class PhishingApiService {
  PhishingApiService({http.Client? client, String? baseUrl})
    : _client = client ?? http.Client(),
      _baseUrl = baseUrl ?? ApiConfig.baseUrl;

  final http.Client _client;
  final String _baseUrl;

  Future<DetectionResult> predict(String url) async {
    final uri = Uri.parse('$_baseUrl/predict');
    try {
      final response = await _client
          .post(
            uri,
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({'url': url}),
          )
          .timeout(ApiConfig.timeout);

      if (response.statusCode != 200) {
        throw PhishingApiException(
          'Backend returned status ${response.statusCode}: ${response.body}',
        );
      }

      final Map<String, dynamic> json =
          jsonDecode(response.body) as Map<String, dynamic>;
      return DetectionResult.fromJson(json);
    } on TimeoutException {
      throw PhishingApiException(
        'The backend did not respond within ${ApiConfig.timeout.inSeconds}s. '
        'Is the FastAPI server running and reachable at $_baseUrl?',
      );
    } on SocketException catch (e) {
      throw PhishingApiException(
        'Cannot reach the backend at $_baseUrl. '
        'Check that your phone and laptop are on the same Wi-Fi and that '
        'the server is started with `--host 0.0.0.0`. (${e.message})',
      );
    } on FormatException {
      throw PhishingApiException(
        'Backend returned a response that was not valid JSON.',
      );
    }
  }

  Future<bool> healthCheck() async {
    final uri = Uri.parse('$_baseUrl/health');
    try {
      final response = await _client.get(uri).timeout(ApiConfig.timeout);
      if (response.statusCode != 200) return false;
      final json = jsonDecode(response.body) as Map<String, dynamic>;
      return json['model_loaded'] == true;
    } catch (_) {
      return false;
    }
  }

  void dispose() => _client.close();
}
