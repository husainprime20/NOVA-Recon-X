import 'dart:convert';

import 'package:http/http.dart' as http;

class NovaApiException implements Exception {
  const NovaApiException(this.message, {this.statusCode});
  final String message;
  final int? statusCode;

  @override
  String toString() => message;
}

class NovaApi {
  NovaApi({required this.baseUrl, required this.apiKey});

  final String baseUrl;
  final String apiKey;

  Uri _uri(String path) {
    final normalized = baseUrl.trim().replaceFirst(RegExp(r'/+$'), '');
    return Uri.parse('$normalized$path');
  }

  Map<String, String> get _headers => {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'X-NOVA-API-Key': apiKey,
      };

  Future<Map<String, dynamic>> health() async {
    try {
      final response = await http.get(
        _uri('/api/health'),
        headers: const {'Accept': 'application/json'},
      ).timeout(const Duration(seconds: 8));
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw NovaApiException(
          'Health check returned HTTP ${response.statusCode}.',
          statusCode: response.statusCode,
        );
      }
      return _decode(response.body);
    } on NovaApiException {
      rethrow;
    } catch (_) {
      throw const NovaApiException(
        'Could not reach the NOVA API. Check the address and that the service is running.',
      );
    }
  }

  Future<Map<String, dynamic>> createAssessment({
    required String target,
    required String authorizationReference,
  }) async {
    try {
      final response = await http
          .post(
            _uri('/api/assessments'),
            headers: _headers,
            body: jsonEncode({
              'target': target.trim(),
              'authorization_confirmed': true,
              'authorization_reference': authorizationReference.trim(),
            }),
          )
          .timeout(const Duration(minutes: 4));
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw NovaApiException(
          _errorMessage(response),
          statusCode: response.statusCode,
        );
      }
      return _decode(response.body);
    } on NovaApiException {
      rethrow;
    } catch (_) {
      throw const NovaApiException(
        'The assessment request failed or timed out. Check the API service and try again.',
      );
    }
  }

  Future<Map<String, dynamic>> getAssessment(String id) async {
    try {
      final response = await http
          .get(_uri('/api/assessments/${Uri.encodeComponent(id)}'), headers: _headers)
          .timeout(const Duration(seconds: 20));
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw NovaApiException(
          _errorMessage(response),
          statusCode: response.statusCode,
        );
      }
      return _decode(response.body);
    } on NovaApiException {
      rethrow;
    } catch (_) {
      throw const NovaApiException('Could not retrieve this assessment.');
    }
  }

  Map<String, dynamic> _decode(String body) {
    try {
      final value = jsonDecode(body);
      if (value is Map<String, dynamic>) return value;
      throw const NovaApiException('The API returned an unexpected response.');
    } on FormatException {
      throw const NovaApiException('The API returned invalid JSON.');
    }
  }

  String _errorMessage(http.Response response) {
    try {
      final body = jsonDecode(response.body);
      if (body is Map && body['detail'] is String) {
        return 'HTTP ${response.statusCode}: ${body['detail']}';
      }
    } catch (_) {
      // Keep the user-facing error generic if the response is not JSON.
    }
    return 'API request failed with HTTP ${response.statusCode}.';
  }
}
