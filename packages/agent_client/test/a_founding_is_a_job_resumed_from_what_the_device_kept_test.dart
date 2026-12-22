import 'dart:convert';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// Founding a machine is a job the core keeps: the answer is the attempt and
/// its state, a founding waiting on the machine is a state to resume from and
/// not a failure, and a refusal is thrown in the core's own words. Fails when
/// a waiting founding is reported as failed, when resume or abandon reach the
/// wrong route, or when a refusal loses its reason.
void main() {
  CoreService core(http.Response Function(http.Request r) answer, List<String> seen) => CoreService(
        baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
        inner: MockClient((r) async {
          seen.add('${r.method} ${r.url.path}');
          return answer(r);
        }),
      );

  http.Response attempt(String state, int status, {String error = ''}) => http.Response(
      jsonEncode({'attempt_id': 'A1', 'state': state, if (error.isNotEmpty) 'error': error}), status);

  test('a founding waiting on the machine is returned as its state, not thrown', () async {
    final seen = <String>[];
    final c = core((r) => r.url.path == '/api/pairing/adopt'
        ? attempt('commit_sent', 202, error: 'the machine cannot be reached')
        : http.Response('{}', 200), seen);
    final a = await c.adoptAgent(
        boxUrl: Uri.parse('https://box.example'), adoptionCode: 'x', measurementSources: const []);
    expect(a['state'], 'commit_sent');
    expect(a['attempt_id'], 'A1');
  });

  test('an expired founding is returned as its state', () async {
    final c = core((r) => attempt('expired', 410), []);
    final a = await c.resumeFoundingAttempt('A1');
    expect(a['state'], 'expired');
  });

  test('resume and abandon reach the attempt by its identifier', () async {
    final seen = <String>[];
    final c = core((r) => r.url.path.endsWith('/abandon')
        ? attempt('abandoned', 200)
        : attempt('founded', 200), seen);
    expect((await c.resumeFoundingAttempt('A/1'))['state'], 'founded');
    expect((await c.abandonFoundingAttempt('A/1'))['state'], 'abandoned');
    expect(seen, [
      'POST /api/pairing/attempts/A%2F1/resume',
      'POST /api/pairing/attempts/A%2F1/abandon',
    ]);
  });

  test('the attempts are listed as the core keeps them', () async {
    final c = core(
        (r) => http.Response(
            jsonEncode({
              'attempts': [
                {'attempt_id': 'A2', 'state': 'checked'},
                {'attempt_id': 'A1', 'state': 'founded'},
              ],
              'count': 2,
            }),
            200),
        []);
    final all = await c.foundingAttempts();
    expect(all.map((a) => a['state']), ['checked', 'founded']);
  });

  test('a refused founding is returned with the check that failed, for a screen to switch on', () async {
    final c = core(
        (r) => http.Response(
            jsonEncode({
              'attempt_id': 'A1', 'state': 'refused', 'reason': 'check_failed:owner_not_exactly',
              'error': 'the prepared founding names another owner',
            }),
            403),
        []);
    final a = FoundingAttempt.fromJson(await c.resumeFoundingAttempt('A1'));
    expect(a.state, 'refused');
    expect(a.failedCheck, 'owner_not_exactly');
    expect(a.hasEnded, isTrue);
  });

  test('a machine that needs an update and one waited for are told apart', () async {
    final update = FoundingAttempt.fromJson({'attempt_id': 'A', 'state': 'refused', 'reason': 'update_needed'});
    final waiting = FoundingAttempt.fromJson(
        {'attempt_id': 'B', 'state': 'commit_sent', 'reason': 'waiting_for_machine', 'expires_at': '2026-12-01T00:00:00Z'});
    expect(update.needsAnUpdate, isTrue);
    expect(waiting.hasEnded, isFalse);
    expect(waiting.expiresAt, isNotEmpty);
  });

  test('a measurement a development build did not check is read, and is empty otherwise', () {
    final unchecked = FoundingAttempt.fromJson(
        {'attempt_id': 'A', 'state': 'founded', 'unchecked_measurement': 'ab' * 48});
    expect(unchecked.uncheckedMeasurement, 'ab' * 48);
    expect(FoundingAttempt.fromJson({'attempt_id': 'B', 'state': 'founded'}).uncheckedMeasurement, isEmpty);
  });

  test('an answer that carries no attempt is thrown with the core\'s words', () async {
    final c = core((r) => http.Response(jsonEncode({'error': 'No such attempt', 'details': 'none here'}), 404), []);
    await expectLater(c.resumeFoundingAttempt('A1'), throwsA(predicate((e) => e.toString().contains('none here'))));
  });

  test('a machine named and not anchored reads as not one of yours', () {
    expect(AdoptedAgent.fromJson({'aid': 'E1', 'standing': 'named_not_anchored'}).isAnchored, isFalse);
    expect(AdoptedAgent.fromJson({'aid': 'E1'}).isAnchored, isFalse);
    expect(AdoptedAgent.fromJson({'aid': 'E1', 'standing': 'anchored'}).isAnchored, isTrue);
  });

  test('a machine that can never be confirmed is founded only by the person\'s explicit choice', () async {
    final bodies = <Map<String, dynamic>>[];
    CoreService c() => CoreService(
          baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
          inner: MockClient((r) async {
            if (r.url.path == '/api/pairing/adopt') bodies.add(jsonDecode(r.body) as Map<String, dynamic>);
            return http.Response(jsonEncode({'attempt_id': 'A', 'state': 'founded'}), 200);
          }),
        );
    await c().adoptAgent(boxUrl: Uri.parse('https://box.example'), adoptionCode: 'x', measurementSources: const []);
    await c().adoptAgent(
        boxUrl: Uri.parse('https://box.example'),
        adoptionCode: 'x',
        measurementSources: const [],
        acceptNeverConfirmed: true);
    expect(bodies[0].containsKey('accept_never_confirmed'), isFalse);
    expect(bodies[1]['accept_never_confirmed'], isTrue);
  });

  test('every reason the core gives is read, and one this client does not know passes through', () {
    for (final reason in [
      'cannot_sign', 'unreadable_measurement', 'owner_identity_cannot_anchor', 'internal',
      'abandoned_outcome_unknown', 'founded_before_abandon', 'a_reason_added_later',
    ]) {
      expect(FoundingAttempt.fromJson({'attempt_id': 'A', 'state': 'refused', 'reason': reason}).reason, reason);
    }
  });
}
