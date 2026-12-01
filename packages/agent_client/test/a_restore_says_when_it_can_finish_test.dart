import 'dart:convert';

import 'package:agent_client/services/recovery_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

RecoveryService answering(Map<String, dynamic> body) => RecoveryService(
      baseUrl: 'http://agent.test',
      client: MockClient((_) async => http.Response(jsonEncode(body), 200)),
    );

Map<String, dynamic> session({required bool canFinishNow}) => {
      'id': 's1',
      'state': canFinishNow ? 'verified' : 'pending_cancel_window',
      'started_at': '2026-11-30T12:00:00Z',
      'complete_after':
          canFinishNow ? '2026-11-30T12:00:00Z' : '2026-12-03T12:00:00Z',
      'cancel_window': canFinishNow ? '0s' : '72h0m0s',
      'assurance_band': 'unknown',
      'rotation_done': false,
      'can_finish_now': canFinishNow,
    };

void main() {
  test('a restore with no wait says it can finish now', () async {
    final sess = await answering(session(canFinishNow: true)).getSession('s1');
    expect(sess.canFinishNow, isTrue);
  });

  test('a restore that waits says it cannot finish yet, and after when',
      () async {
    final sess = await answering(session(canFinishNow: false)).getSession('s1');
    expect(sess.canFinishNow, isFalse);
    expect(sess.completeAfter, '2026-12-03T12:00:00Z');
  });

  test('a session from an Identity Agent that does not say is not finishable',
      () async {
    final body = session(canFinishNow: true)..remove('can_finish_now');
    final sess = await answering(body).getSession('s1');
    expect(sess.canFinishNow, isFalse);
  });
}
