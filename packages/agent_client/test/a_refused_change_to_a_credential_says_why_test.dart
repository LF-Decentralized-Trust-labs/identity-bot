import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// The Identity Agent refuses to delete, accept or reject a credential in words
// for the person who asked: what holds, and what they can do instead. The client
// hands them on.
CoreService answering(String body, int status) => CoreService(
      baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
      ownerSeed: () async => Uint8List.fromList(List.filled(32, 7)),
      ownerAid: 'EOwner',
      inner: MockClient((_) async => http.Response(body, status)),
    );

const _why =
    "You issued this credential, so it can't be deleted. Withdraw it instead.";

void main() {
  final calls = <String, Future<void> Function(CoreService)>{
    'delete': (core) => core.deleteCredential('Esaid'),
    'accept': (core) => core.acceptCredential('Esaid'),
    'reject': (core) => core.rejectCredential('Esaid'),
  };

  for (final call in calls.entries) {
    final title = 'Failed to ${call.key} credential';

    for (final status in [404, 409]) {
      test('${call.key}: a $status carries the reason the core gave', () async {
        final core =
            answering(jsonEncode({'error': title, 'details': _why}), status);
        await expectLater(call.value(core),
            throwsA(predicate((e) => '$e' == 'Exception: $title: $_why')));
      });
    }

    test('${call.key}: a fault gives its title and not its details', () async {
      final core = answering(
          jsonEncode({'error': title, 'details': 'database is locked'}), 500);
      await expectLater(call.value(core),
          throwsA(predicate((e) => '$e' == 'Exception: $title')));
    });

    test('${call.key}: an answer that is not JSON gives its status', () async {
      final core = answering('<html>502 Bad Gateway</html>', 502);
      await expectLater(call.value(core),
          throwsA(predicate((e) => '$e' == 'Exception: $title: 502')));
    });
  }
}
