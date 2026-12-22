import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// The Identity Agent refuses a picture in words: what was sent, and what a
// picture may be. Those words are in the answer's details, and a screen can only
// show them if the client hands them on. Both calls that send a picture do,
// and neither hands on text that was not written for a person.
CoreService answering(String body, int status) => CoreService(
      baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
      ownerSeed: () async => Uint8List.fromList(List.filled(32, 7)),
      ownerAid: 'EOwner',
      inner: MockClient((_) async => http.Response(body, status)),
    );

const _reason = 'that picture is 512 by 512 pixels; a picture is at most 100 '
    'by 100, so make it smaller before sending it';

void main() {
  final calls = <String, Future<Object?> Function(CoreService)>{
    'saving the profile': (core) =>
        core.saveProfile(ProfileResponse(fullName: 'Ada', photo: 'x')),
    'drawing a picture': (core) => core.stylizeAvatar('x'),
  };

  for (final call in calls.entries) {
    test('${call.key}: a refused picture carries the reason the core gave',
        () async {
      final core = answering(
          jsonEncode(
              {'error': 'That picture cannot be used', 'details': _reason}),
          400);
      await expectLater(
          call.value(core),
          throwsA(predicate((e) =>
              '$e' == 'Exception: That picture cannot be used: $_reason')));
    });

    test('${call.key}: a fault gives its title and not its details', () async {
      final core = answering(
          jsonEncode({
            'error': 'Failed to save profile',
            'details': 'database is locked (5) (SQLITE_BUSY)',
          }),
          500);
      await expectLater(
          call.value(core),
          throwsA(predicate(
              (e) => '$e' == 'Exception: Failed to save profile')));
    });

    test('${call.key}: an answer that is not JSON gives no raw text',
        () async {
      final core = answering('<html>502 Bad Gateway</html>', 502);
      await expectLater(
          call.value(core),
          throwsA(predicate(
              (e) => '$e'.contains('502') && !'$e'.contains('<html>'))));
    });
  }
}
