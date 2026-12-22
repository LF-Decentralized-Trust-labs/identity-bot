import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/models/waiting_requests.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// What waits for this person reaches the front end with who asked, what for
/// and what opens it, and an asker that did not answer is never dropped.
void main() {
  CoreService answering(int status, Object body) => CoreService(
      baseUrl: 'http://core.test',
      ownerSeed: () async => Uint8List.fromList(List.filled(32, 7)),
      ownerAid: 'EOwner',
      inner: MockClient((r) async {
        expect(r.method, 'GET');
        expect(r.url.path, '/api/waiting-requests');
        return http.Response(jsonEncode(body), status);
      }));

  test('requests and troubles are both given', () async {
    final got = await answering(200, {
      'requests': [
        {
          'from': 'EOrg',
          'from_name': 'Riverside Bakery',
          'action': 'owner_consent',
          'name': 'Create AI agent',
          'url': 'https://org.test/i/abc',
          'expires': '2026-12-29T10:00:00Z',
        },
      ],
      'troubles': [
        {'from': 'EB', 'from_name': 'B', 'why': 'clocks_differ'},
        {'from': 'EC', 'from_name': 'C', 'why': 'not_checked'},
        {'from': 'ED', 'from_name': 'D', 'why': 'a reason not known here'},
      ],
    }).waitingRequests();
    expect(got.requests.single.fromName, 'Riverside Bakery');
    expect(got.requests.single.name, 'Create AI agent');
    expect(got.requests.single.url, 'https://org.test/i/abc');
    expect(got.requests.single.expires, DateTime.utc(2026, 12, 29, 10));
    expect(got.troubles.map((t) => t.why), [
      WaitingTroubleWhy.clocksDiffer,
      WaitingTroubleWhy.notChecked,
      WaitingTroubleWhy.noAnswer,
    ]);
  });

  test('a core that cannot say throws, and is not an empty list', () {
    expect(answering(500, {'error': 'x'}).waitingRequests(), throwsException);
    for (final said in [
      <String, dynamic>{},
      {'error': 'x'},
      {'requests': null, 'troubles': []},
      {'requests': []},
    ]) {
      expect(answering(200, said).waitingRequests(), throwsFormatException);
    }
  });
}
