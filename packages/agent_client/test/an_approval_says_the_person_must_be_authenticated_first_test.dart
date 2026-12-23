import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/models/person_not_authenticated.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// An approval the core would not sign until the person is authenticated is
/// told apart from every other refusal, so a front end hands them to the
/// authentication provider instead of showing an error.
void main() {
  Future<Object?> refusedWith(int status, String body) async {
    final core = CoreService(
        baseUrl: 'http://core.test',
        ownerSeed: () async => Uint8List.fromList(List.filled(32, 7)),
        ownerAid: 'EOwner',
        inner: MockClient((_) async => http.Response(body, status)));
    try {
      await core.scanExecute(
          url: 'https://org.test/i/abc', approved: true, askDigest: 'E1');
    } catch (e) {
      return e;
    }
    return null;
  }

  test('the refusal carries the score the action needs', () async {
    final e = await refusedWith(
        403,
        jsonEncode({
          'error': 'This device needs to check it is you.',
          'reason': 'person_not_authenticated',
          'needs_score': 80,
        }));
    expect(e, isA<PersonNotAuthenticated>());
    expect((e as PersonNotAuthenticated).needsScore, 80);
    expect('$e', 'This device needs to check it is you.');
  });

  test('another refusal is not taken for it', () async {
    for (final (status, body) in [
      (403, jsonEncode({'error': 'not_authorized', 'reason': 'owner_only'})),
      (403, 'not JSON'),
      (502, jsonEncode({'reason': 'person_not_authenticated'})),
    ]) {
      expect(await refusedWith(status, body),
          allOf(isNotNull, isNot(isA<PersonNotAuthenticated>())),
          reason: '$status $body');
    }
  });
}
