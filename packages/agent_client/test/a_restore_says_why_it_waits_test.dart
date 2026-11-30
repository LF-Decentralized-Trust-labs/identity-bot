import 'dart:convert';

import 'package:agent_client/services/recovery_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

RecoveryService answering(int status, Map<String, dynamic> body) =>
    RecoveryService(
      baseUrl: 'http://agent.test',
      client: MockClient((_) async => http.Response(jsonEncode(body), status)),
    );

void main() {
  test('a restore waiting for witnesses says which, and how many answered',
      () async {
    final svc = answering(503, {
      'error': 'Waiting for the witnesses',
      'details': 'this recovery is waiting for the identity\'s witnesses: ...',
      'waiting_for': {
        'for': 'history',
        'reason':
            '1 of the 2 witnesses this identity names answered holding its key log, and 2 must',
        'named': 2,
        'answered': 1,
        'needed': 2,
        'unlocated': ['BWitnessNotInTheRegistry'],
        'unreached': ['BWitnessDown'],
      },
    });
    await expectLater(
      svc.activate('s1', mnemonic: 'words'),
      throwsA(isA<RecoveryWaitingForWitnesses>()
          .having((e) => e.waitingFor, 'for', 'history')
          .having((e) => e.answered, 'answered', 1)
          .having((e) => e.needed, 'needed', 2)
          .having((e) => e.unlocated, 'unlocated', [
        'BWitnessNotInTheRegistry'
      ]).having((e) => e.unreached, 'unreached', ['BWitnessDown'])),
    );
  });

  test('a restore refused for duplicity carries both events', () async {
    final svc = answering(409, {
      'error': 'Duplicitous key log',
      'details': '...',
      'duplicity': {
        'at': 1,
        'held_event': '{"s":"1","d":"EA"}',
        'rival_event': '{"s":"1","d":"EB"}',
        'why': 'two histories'
      },
    });
    await expectLater(
      svc.activate('s1', mnemonic: 'words'),
      throwsA(isA<RecoveryRefusedForDuplicity>()
          .having((e) => e.at, 'at', 1)
          .having((e) => e.heldEvent, 'held', contains('EA'))
          .having((e) => e.rivalEvent, 'rival', contains('EB'))),
    );
  });

  test('a finished restore says what the witnesses held beyond the backup',
      () async {
    final svc = answering(200, {
      'id': 's1',
      'state': 'activated',
      'started_at': '',
      'complete_after': '',
      'cancel_window': '',
      'assurance_band': 'unknown',
      'rotation_done': true,
      'witnessed_beyond_backup': {
        'events': 2,
        'establishment': 0,
        'interactions': 2,
        'witnessed_tip': 2
      },
    });
    final sess = await svc.activate('s1', mnemonic: 'words');
    expect(sess.witnessedBeyondBackup?.events, 2);
    expect(sess.witnessedBeyondBackup?.interactions, 2);
  });

  test('a session read while waiting carries the wait', () async {
    final svc = answering(200, {
      'id': 's1',
      'state': 'activating',
      'started_at': '',
      'complete_after': '',
      'cancel_window': '',
      'assurance_band': 'unknown',
      'rotation_done': true,
      'waiting': 'this recovery is waiting for the identity\'s witnesses: ...',
      'waiting_for': {
        'for': 'receipts',
        'reason': 'held by 0 of 1',
        'named': 1,
        'answered': 0,
        'needed': 1
      },
    });
    final sess = await svc.getSession('s1');
    expect(sess.waiting, isNotEmpty);
    expect(sess.waitingFor?.waitingFor, 'receipts');
    expect(sess.waitingFor?.needed, 1);
  });
}
