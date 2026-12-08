import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/services/core_service.dart';
import 'package:agent_client/services/recovery_service.dart';
import 'package:agent_client/services/replacing_a_lost_machine.dart';
import 'package:agent_client/services/the_ceremony_this_device_agreed_to.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// The owners alone change an organisation's keys. These pin the client's side
// of the wire for what that asks of a front end: the machine's routine change
// of key is a ceremony the owners sign, every request to sign a new machine
// key carries the machine's attestation of it, a waiting machine replaces a
// lost one through its owners, a machine the owners no longer list says so,
// and a restore of an organisation waits for its owner's device to sign.
void main() {
  setUp(() => FlutterSecureStorage.setMockInitialValues({}));

  (CoreService, List<http.Request>) coreAnswering(
      http.Response Function(http.Request) answer) {
    final seen = <http.Request>[];
    return (
      CoreService(
        baseUrl: 'http://core.test',
        ownerSeed: () async => Uint8List.fromList(List.filled(32, 7)),
        ownerAid: 'EOwner',
        inner: MockClient((r) async {
          seen.add(r);
          return answer(r);
        }),
      ),
      seen
    );
  }

  Map<String, dynamic> bodyOf(http.Request r) =>
      Map<String, dynamic>.from(jsonDecode(r.body) as Map);

  test('the machine’s routine change of key is asked of the owners, and the ceremony says so', () async {
    final (core, seen) = coreAnswering((_) => http.Response(
        jsonEncode({
          'ceremony': {
            'id': 'c1', 'threshold': 2, 'new_machine_key': true, 'status': 'collecting',
            'invited': [
              {'name': 'the owner EA', 'invite_url': 'u1', 'existing': true, 'owner_aid': 'EA'},
            ],
          }
        }),
        201));
    final c = await core.startOwnerCeremony(const [], newMachineKey: true, remove: const ['EB']);
    final asked = bodyOf(seen.single);
    expect(seen.single.url.path, '/api/owners/ceremony');
    expect(asked['new_machine_key'], isTrue);
    expect(asked['remove'], ['EB']);
    expect(asked.containsKey('hand_over'), isFalse);
    expect(c.newMachineKey, isTrue);
    expect(c.isAReplacement, isFalse);
    expect(c.invited.single.existing, isTrue);
    expect(c.invited.single.ownerAid, 'EA');
  });

  test('a request to sign carries the machine’s attestation whenever the terms give one, and only then', () async {
    final (core, seen) = coreAnswering((_) => http.Response(
        jsonEncode({'signature_b64': base64Encode(List.filled(64, 1)), 'index': 1, 'ondex': 0}), 200));
    final offer = {'public_key': 'DNew', 'backup_signing_key': 'AAAA', 'attestation': 'BBBB'};
    await core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const [], machineOffer: offer);
    await core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const []);
    expect(seen.first.url.path, '/api/redeemed-invites/ceremony-signature');
    expect(bodyOf(seen.first)['machine_offer'], offer);
    expect(bodyOf(seen.last).containsKey('machine_offer'), isFalse);
  });

  test('a request to sign carries the machine’s proposal and the replacement whenever the terms give them', () async {
    final (core, seen) = coreAnswering((_) => http.Response(
        jsonEncode({'signature_b64': base64Encode(List.filled(64, 1)), 'index': 1, 'ondex': 0}), 200));
    final replacement = {'organisation': 'EOrg', 'claimer': 'EA', 'owner_signature': 'sig'};
    await core.signACeremonyRotation('tok',
        raw: [1, 2], threshold: 1, removed: const [], machineProposal: 'cHJvcG9zYWw=', replacement: replacement);
    await core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const []);
    expect(bodyOf(seen.first)['machine_proposal'], 'cHJvcG9zYWw=');
    expect(bodyOf(seen.first)['replacement'], replacement);
    expect(bodyOf(seen.last).containsKey('machine_proposal'), isFalse);
    expect(bodyOf(seen.last).containsKey('replacement'), isFalse);
    final terms = CeremonyTerms.fromJson({
      'stage': 'rot1', 'hand_over': false, 'threshold': 1, 'aid': 'EOrg', 'sn': '1', 'prior': 'EP', 'd': 'ED',
      'machine_key': 'DNew', 'new_machine_key': false, 'removed': [], 'toad': '0', 'cuts': [], 'adds': [],
      'anchors': [], 'owners': [], 'machine_proposal': 'cHJvcG9zYWw=', 'replacement': replacement,
    });
    expect(terms.machineProposal, 'cHJvcG9zYWw=');
    expect(terms.replacement?.asGiven, replacement);
    expect(terms.replacement?.claimer, 'EA');
  });

  test('what a person agrees to names the owner who asked for a replacement, and another owner is a difference',
      () {
    CeremonyTerms termsAskedBy(String claimer) => CeremonyTerms.fromJson({
          'stage': 'rot1', 'hand_over': false, 'threshold': 1, 'aid': 'EOrg', 'sn': '1', 'prior': 'EP', 'd': 'ED',
          'machine_key': 'DNew', 'new_machine_key': true, 'removed': [], 'toad': '0', 'cuts': [], 'adds': [],
          'anchors': [], 'owners': [],
          'replacement': {'organisation': 'EOrg', 'claimer': claimer, 'offer': {'public_key': 'DNew'}},
        });
    final agreed = CeremonyAgreement.of(termsAskedBy('EA'));
    expect(jsonDecode(agreed.toJson())['replacement_claimer'], 'EA');
    expect(agreed.differenceFrom(termsAskedBy('EA')), isNull);
    expect(agreed.differenceFrom(termsAskedBy('EB')), contains('asked for the replacement'));
  });

  test('a ceremony a restore opened carries the approving owner’s opening, and a request to sign sends it', () async {
    final opening = {
      'text': jsonEncode({'owner_aid': 'EA', 'role': 'open_restore_ceremony'}),
      'signatures': ['sig'],
      'owner_kel': [],
    };
    final terms0 = <String, dynamic>{
      'status': 'signing', 'stage': 'rot1', 'threshold': 2, 'aid': 'EOrg', 'sn': '3', 'prior': 'EP', 'd': 'ED',
      'from': 'EF', 'machine_key': 'DNew', 'new_machine_key': true, 'owners': [], 'removed': [],
      'machine_offer': {'public_key': 'DNew'},
    };
    final terms = CeremonyTerms.fromJson({...terms0, 'restore_opening': opening});
    expect(terms.restoreOpening, opening);
    expect(terms.restoreApprovedBy, 'EA');
    expect(CeremonyTerms.fromJson({...terms0, 'restore_opening': null}).restoreApprovedBy, '');
    final (core, seen) = coreAnswering((_) => http.Response(
        jsonEncode({'signature_b64': base64Encode(List.filled(64, 1)), 'index': 1, 'ondex': 0}), 200));
    await core.signACeremonyRotation('tok', raw: [1, 2], threshold: 2, removed: const [],
        machineOffer: terms.machineOffer, restoreOpening: terms.restoreOpening);
    expect(bodyOf(seen.single)['restore_opening'], opening);
  });

  test('the statements of the other owners who reveal a key are sent, and a refusal for one comes back with its code', () async {
    final statement = {'aid': 'EC', 'statement': '{}', 'signature': 'sig'};
    final (core, seen) = coreAnswering((r) => (bodyOf(r)['revealed'] as List).isNotEmpty
        ? http.Response(jsonEncode({'signature_b64': base64Encode(List.filled(64, 1)), 'index': 1, 'ondex': 0}), 200)
        : http.Response('that rotation reveals the key of EC, an owner now, and no statement of theirs binds it', 409,
            headers: {'refusal-code': anOwnerWhoRevealsAKeyDidNotBindTheirPair}));
    await expectLater(
        core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const []),
        throwsA(isA<CeremonyNotSigned>()
            .having((e) => e.refusalCode, 'code', anOwnerWhoRevealsAKeyDidNotBindTheirPair)));
    await core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const [], revealed: [statement]);
    expect(bodyOf(seen.last)['revealed'], [statement]);
  });

  test('the person\u2019s confirmation that an earlier rotation is abandoned is sent, and a refusal comes back in the Identity Agent\u2019s words with its code', () async {
    final (core, seen) = coreAnswering((r) => bodyOf(r)['abandon_earlier'] == true
        ? http.Response(jsonEncode({'signature_b64': base64Encode(List.filled(64, 1)), 'index': 1, 'ondex': 0}), 200)
        : http.Response('this device already signed a different rotation from the establishment event', 409,
            headers: {'refusal-code': anotherRotationSignedFromThisEvent}));
    await expectLater(
        core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const []),
        throwsA(isA<CeremonyNotSigned>()
            .having((e) => e.mayAbandonTheEarlier, 'may abandon', isTrue)
            .having((e) => e.reason, 'reason', contains('already signed a different rotation'))));
    expect(bodyOf(seen.last).containsKey('abandon_earlier'), isFalse);
    await core.signACeremonyRotation('tok', raw: [1, 2], threshold: 1, removed: const [], abandonEarlier: true);
    expect(bodyOf(seen.last)['abandon_earlier'], isTrue);
  });

  test('a machine the owners no longer list says so, and one they list does not', () async {
    final (listed, _) = coreAnswering((_) => http.Response(
        jsonEncode({'initialized': true, 'aid': 'EOrg', 'event_count': 3}), 200));
    expect((await listed.getIdentity()).isNoLongerListed, isFalse);
    final (dropped, _) = coreAnswering((_) => http.Response(
        jsonEncode({'initialized': true, 'aid': 'EOrg', 'no_longer_listed': 'ERot'}), 200));
    final identity = await dropped.getIdentity();
    expect(identity.isNoLongerListed, isTrue);
    expect(identity.noLongerListed, 'ERot');
  });

  group('replacing a machine lost with no backup', () {
    (http.Client, List<http.Request>) answering(int status, Map<String, Object?> body) {
      final seen = <http.Request>[];
      return (
        MockClient((r) async {
          seen.add(r);
          return http.Response(jsonEncode(body), status);
        }),
        seen
      );
    }

    test('asks this device’s Identity Agent, which answers the waiting machine’s ceremony', () async {
      final (client, seen) = answering(200, {
        'ceremony': {
          'id': 'c1', 'threshold': 2, 'new_machine_key': true, 'status': 'collecting',
          'replacement': {'organisation': 'EOrg', 'offer': {'public_key': 'DNew'}},
          'invited': [
            {'name': 'the owner EMe', 'invite_url': 'u1', 'existing': true, 'owner_aid': 'EMe'},
            {'name': 'the owner EYou', 'invite_url': 'u2', 'existing': true, 'owner_aid': 'EYou'},
          ],
        },
        'note': 'each owner scans their own code',
        'owner_aid': 'EMe',
      });
      final started = await askToReplaceALostMachine(client, 'http://phone.test',
          organisation: 'EOrg', boxUrl: Uri.parse('https://box.test'), adoptionCode: 'ABCD',
          acceptedMeasurements: const ['aa']);
      expect(seen.single.url.path, '/api/organisations/EOrg/replace-machine');
      expect(bodyOf(seen.single),
          {'box_url': 'https://box.test', 'adoption_code': 'ABCD', 'accepted_measurements': ['aa']});
      expect(started.ceremony.replacementOf, 'EOrg');
      expect(started.ceremony.isAReplacement, isTrue);
      expect(started.mine!.inviteUrl, 'u1');
      expect(started.theOtherOwners.map((i) => i.ownerAid), ['EYou']);
      expect(started.note, isNotEmpty);
    });

    test('each refusal reaches a screen as itself', () async {
      for (final (status, body, want) in [
        (403, {'error': 'Not an owner', 'code': 'not_an_owner', 'details': 'x'}, MachineReplacementRefusal.notAnOwner),
        (409, {'error': 'No log', 'code': 'not_an_owner', 'details': 'x'}, MachineReplacementRefusal.notAnOwner),
        (409, {'error': 'No proof', 'code': 'attestation_refused', 'details': 'x'},
            MachineReplacementRefusal.attestationRefused),
        (503, {'error': 'Not yet', 'details': 'x'}, MachineReplacementRefusal.proofNotCheckableYet),
        (502, {'error': 'Unreachable', 'details': 'x'}, MachineReplacementRefusal.machineUnreachable),
        (409, {'error': 'A replacement is already under way', 'details': 'x'}, MachineReplacementRefusal.other),
      ]) {
        final (client, _) = answering(status, body);
        await expectLater(
            askToReplaceALostMachine(client, 'http://phone.test',
                organisation: 'EOrg', boxUrl: Uri.parse('https://box.test'), adoptionCode: 'ABCD'),
            throwsA(isA<MachineReplacementRefused>()
                .having((e) => e.reason, 'reason', want)
                .having((e) => e.title, 'title', body['error'])),
            reason: '$status $body');
      }
    });
  });

  group('a restore of an organisation', () {
    test('says while it waits for the owner’s device to sign its recovery rotation', () async {
      final svc = RecoveryService(
          baseUrl: 'http://agent.test',
          client: MockClient((_) async => http.Response(
              jsonEncode({
                'id': 's1', 'state': 'activating',
                'waiting': 'the recovery rotation is made and signed by this machine, and waits for the owners to sign it',
                'awaiting_owners': {'event_b64': 'cm90', 'd': 'ERot'},
              }),
              200)));
      final s = await svc.getSession('s1');
      expect(s.isAwaitingOwners, isTrue);
      expect(s.awaitingOwners!.digest, 'ERot');
      expect(s.waiting, isNotEmpty);
    });

    test('refused because the owners must sign is thrown as that, by its code', () async {
      for (final code in [
        RecoveryRefusedTheOwnersMustSign.notAnOwner,
        RecoveryRefusedTheOwnersMustSign.otherOwnersMustSign,
        RecoveryRefusedTheOwnersMustSign.ownerKeyNotCommitted,
      ]) {
        final svc = RecoveryService(
            baseUrl: 'http://agent.test',
            client: MockClient((_) async => http.Response(
                jsonEncode({'error': 'The owners must sign this rotation', 'code': code, 'details': 'why'}),
                409)));
        await expectLater(
            svc.activate('s1', mnemonic: 'words'),
            throwsA(isA<RecoveryRefusedTheOwnersMustSign>()
                .having((e) => e.code, 'code', code)
                .having((e) => e.reason, 'reason', 'why')),
            reason: code);
      }
    });
  });

  // An identity whose owners name its keys is restored only by their
  // approval: a machine refuses a recovery phrase at verify, start and
  // activate with the_owners_approve_this_restore, and a screen tells that
  // answer from every other failure. An owner's device that opens the owners'
  // ceremony of a restore answers each owner's invitation, and a device that
  // will not sign a new machine key says why by its code.
  RecoveryService recoveryAnswering(
          http.Response Function(http.Request) answer) =>
      RecoveryService(
        baseUrl: 'http://agent.test',
        client: MockClient((r) async => answer(r)),
      );
  http.Response theOwnersApprove(http.Request _) => http.Response(
      jsonEncode({
        'error': 'Restored by its owners',
        'details':
            'this identity is restored by its owners\' approval, not by a recovery phrase',
        'code': 'the_owners_approve_this_restore',
      }),
      409);

  test('verify, start and activate throw the owners-approve refusal as itself',
      () async {
    final svc = recoveryAnswering(theOwnersApprove);
    await expectLater(svc.verify(mnemonic: 'm', archiveB64: 'YQ=='),
        throwsA(isA<RecoveryRefusedTheOwnersApproveThisRestore>()));
    await expectLater(svc.start(mnemonic: 'm', archiveB64: 'YQ=='),
        throwsA(isA<RecoveryRefusedTheOwnersApproveThisRestore>()));
    await expectLater(
        svc.activate('s1', mnemonic: 'm'),
        throwsA(isA<RecoveryRefusedTheOwnersApproveThisRestore>()
            .having((e) => e.reason, 'reason', contains('owners\' approval'))));
  });

  test('another 409 is not thrown as the owners-approve refusal', () async {
    final svc = recoveryAnswering((_) => http.Response(
        jsonEncode({'error': 'Busy', 'code': 'ceremony_under_way'}), 409));
    await expectLater(svc.start(mnemonic: 'm', archiveB64: 'YQ=='),
        throwsA(isNot(isA<RecoveryRefusedTheOwnersApproveThisRestore>())));
  });

  test(
      'the outcome of a restore that opened the owners\' ceremony carries each invitation',
      () async {
    late Map<String, dynamic> asked;
    final svc = recoveryAnswering((r) {
      asked = jsonDecode(r.body) as Map<String, dynamic>;
      expect(r.url.path, '/api/restore/device/outcome');
      return http.Response(
          jsonEncode({
            'state': 'awaiting_owners',
            'code': '',
            'ceremony_id': 'c1',
            'invitations': [
              {
                'owner_aid': 'EA',
                'name': 'Ann',
                'invite_url': 'https://m.test/i/a'
              },
              {
                'owner_aid': 'EC',
                'name': 'Cy',
                'invite_url': 'https://m.test/i/c'
              },
            ],
          }),
          200);
    });
    final out = await svc.restoreOutcome('x1');
    expect(asked, {'exchange_id': 'x1'});
    expect(out.state, 'awaiting_owners');
    expect(out.ceremonyId, 'c1');
    expect(out.invitations.map((i) => (i.ownerAid, i.name, i.inviteUrl)), [
      ('EA', 'Ann', 'https://m.test/i/a'),
      ('EC', 'Cy', 'https://m.test/i/c')
    ]);
    await svc.restoreOutcome('x1', abandonEarlier: true);
    expect(asked['abandon_earlier'], true);
  });

  for (final code in [notTheApproversOpening, machineKeyNotProposed]) {
    test('a device that will not sign a new machine key says so as $code',
        () async {
      final (core, _) = coreAnswering((_) =>
          http.Response('not signed', 409, headers: {'refusal-code': code}));
      await expectLater(
          core.signACeremonyRotation('tok',
              raw: [1, 2], threshold: 1, removed: const []),
          throwsA(isA<CeremonyNotSigned>()
              .having((e) => e.refusalCode, 'code', code)));
    });
  }
}
