import 'dart:convert';

import 'package:agent_client/services/recovery_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// A recovery outlives the screen that started it — the wait is measured in
// days — so the core answers GET /api/recovery/sessions with every recovery it
// is holding, and POST /api/recovery/sessions/{id}/cancel stops one during its
// window. Without these the only session a screen could reach was the one it
// started itself.
void main() {
  late List<String> paths;
  late RecoveryService svc;

  setUp(() {
    paths = [];
    final client = MockClient((http.Request r) async {
      paths.add(r.url.path);
      if (r.url.path.endsWith('/cancel')) {
        return http.Response(
            jsonEncode({'id': 's1', 'state': 'cancelled'}), 200);
      }
      return http.Response(
          jsonEncode({
            'sessions': [
              {'id': 's1', 'state': 'pending_cancel_window'},
              {'id': 's2', 'state': 'activated'},
            ],
          }),
          200);
    });
    svc = RecoveryService(baseUrl: 'http://agent.test', client: client);
  });

  test('a screen can list the recoveries the Identity Agent is holding', () async {
    final sessions = await svc.listSessions();
    expect(paths.single, '/api/recovery/sessions');
    expect(sessions.map((s) => s.id), ['s1', 's2']);
    expect(sessions.first.state, 'pending_cancel_window');
  });

  test('an Identity Agent holding nothing lists nothing', () async {
    final sessions = await RecoveryService(
            baseUrl: 'http://agent.test',
            client: MockClient(
                (_) async => http.Response(jsonEncode({'sessions': []}), 200)))
        .listSessions();
    expect(sessions, isEmpty);
  });

  test('a recovery stopped in its window comes back cancelled', () async {
    final s = await svc.cancel('s1');
    expect(paths.single, '/api/recovery/sessions/s1/cancel');
    expect(s.state, 'cancelled');
  });

  test('a recovery says why it stopped and whether it is being put back', () {
    final stopped = RecoverySession.fromJson({
      'id': 's1',
      'state': 'activating',
      'error': 'the disk is full',
      'can_finish_now': true,
    });
    expect(stopped.error, 'the disk is full');
    expect(stopped.isBeingPutBack, isFalse);
    final ending = RecoverySession.fromJson({
      'id': 's1',
      'state': 'activating',
      'putting_back': 'abandoned',
      'waiting_for': {'for': 'receipts', 'another_history': true},
    });
    expect(ending.puttingBack, 'abandoned');
    expect(ending.isBeingPutBack, isTrue);
    expect(ending.canFinishNow, isFalse);
    expect(ending.waitingFor!.anotherHistory, isTrue);
    expect(RecoverySession.fromJson({'id': 's2'}).isBeingPutBack, isFalse);
  });

  test('a recovery that could not be stopped throws', () async {
    final svc = RecoveryService(
        baseUrl: 'http://agent.test',
        client: MockClient((_) async =>
            http.Response(jsonEncode({'details': 'not found'}), 400)));
    await expectLater(svc.cancel('nope'), throwsException);
  });
}
