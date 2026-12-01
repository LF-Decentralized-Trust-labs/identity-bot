import 'dart:convert';

import 'package:agent_client/services/recovery_service.dart';
import 'package:agent_client/services/root_seed_handoff.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// A machine that cannot hold the identity's root seed is refused before a
// restore writes anything, and the core answers that with 412 and the code
// root_seed_refused (412 alone is also a rotation-required recovery, so the
// code is what a client keys on). A screen must be able to tell that refusal
// from every other way an activation fails, as it can for founding.
RecoveryService answering(http.Response Function() answer) => RecoveryService(
      baseUrl: 'http://agent.test',
      client: MockClient((_) async => answer()),
    );

http.Response _refusal() => http.Response(
    jsonEncode({
      'error': 'an identity cannot be created on this computer',
      'details': 'this computer cannot protect a root seed',
      'code': 'root_seed_refused',
    }),
    412);

void main() {
  test('an activation refused for the root seed throws the refusal', () async {
    final svc = answering(_refusal);
    await expectLater(
        svc.activate('s1', mnemonic: 'm'), throwsA(isA<RootSeedRefused>()));
  });

  test('the refusal carries the reason the core gave', () async {
    final svc = answering(_refusal);
    try {
      await svc.activate('s1', mnemonic: 'm');
      fail('the activation should have been refused');
    } on RootSeedRefused catch (e) {
      expect(e.message, contains('this computer cannot protect a root seed'));
    }
  });

  test('a 412 that is not the root-seed refusal is not thrown as one',
      () async {
    final svc = answering(() => http.Response(
        jsonEncode({'error': 'Rotation required', 'details': 'x'}), 412));
    await expectLater(svc.activate('s1', mnemonic: 'm'),
        throwsA(isNot(isA<RootSeedRefused>())));
  });

  test('an activation that waits for the witnesses is still that answer',
      () async {
    final svc = answering(() => http.Response(
        jsonEncode({
          'error': 'Waiting for the witnesses',
          'details': 'not enough of them have answered',
          'waiting_for': {'for': 'receipts', 'needed': 2, 'answered': 1},
        }),
        503));
    await expectLater(svc.activate('s1', mnemonic: 'm'),
        throwsA(isA<RecoveryWaitingForWitnesses>()));
  });
}
