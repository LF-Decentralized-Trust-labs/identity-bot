import 'dart:convert';

import 'package:agent_client/services/approving_a_machine_to_act_for_you.dart';
import 'package:agent_client/services/asking_to_act_for_an_identity.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// A computer being connected takes the identity from its owner's approval of
/// the code it shows, never from what answers at the address (ADR-041
/// Amendment 3).
void main() {
  const localCore = 'http://127.0.0.1:5050';
  const agent = 'https://box.example.test';

  /// A computer whose address says [told], and whose own core makes [read] of
  /// each note in turn (the last one from then on).
  ({AskingToActForAnIdentity asking, List<String> notes}) computer(
      Map<String, dynamic>? told, List<Object> read) {
    final notes = <String>[];
    return (
      notes: notes,
      asking: AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          if (req.url.path == '/api/controller/sign') {
            return http.Response(
                jsonEncode({
                  'controller_aid': 'BTHIS',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200);
          }
          if (req.url.path == '/api/controller/read-approval') {
            expect(req.url.origin, localCore);
            notes.add((jsonDecode(req.body) as Map)['note'] as String);
            final r = read[
                notes.length > read.length ? read.length - 1 : notes.length - 1];
            return r is int
                ? http.Response('{}', r)
                : http.Response(jsonEncode(r), 200);
          }
          return told == null
              ? http.Response('not authorised', 403)
              : http.Response(jsonEncode(told), 200);
        }),
      ),
    );
  }

  Future<WhatThisMachineWasTold?> wait(AskingToActForAnIdentity asking) =>
      asking.waitUntilGranted(agent,
          every: const Duration(milliseconds: 1),
          until: const Duration(milliseconds: 300));

  const said = {
    'aid': 'ESAIDBYTHEADDRESS',
    'your_label': 'Study',
    'your_grade': 'enrolled',
    'your_approval_note': 'LOCKED',
  };

  test('the identity and the choice are the ones the owner named', () async {
    final c = computer(said, [
      {
        'opened': true,
        'verified': true,
        'agent_aid': 'ENAMEDBYTHEOWNER',
        'grade': 'scoped',
      }
    ]);
    final told = await wait(c.asking);
    expect(told!.agentAid, 'ENAMEDBYTHEOWNER');
    expect(told.yourGrade, 'scoped');
    expect(told.yourLabel, 'Study');
    expect(c.notes, ['LOCKED']);
  });

  test('an address that only says "you are approved" ends nothing', () async {
    final c = computer({...said}..remove('your_approval_note'), [500]);
    expect(await wait(c.asking), isNull);
    expect(c.notes, isEmpty);
  });

  test('a note for an earlier code is not an answer to this one', () async {
    final c = computer(said, [
      {'opened': false},
      {'opened': false},
      {'opened': false},
      {'opened': false},
      {'opened': false},
      {'opened': false},
      {'opened': true, 'verified': true, 'agent_aid': 'ENAMED'},
    ]);
    expect((await wait(c.asking))!.agentAid, 'ENAMED');
  });

  test('another identity at the address is said, and not only once unsure',
      () async {
    const no = {'opened': true, 'verified': false, 'why': 'another key history'};
    final slow = computer(said, [
      no,
      no,
      {'opened': true, 'verified': true, 'agent_aid': 'ENAMED'},
    ]);
    expect((await wait(slow.asking))!.agentAid, 'ENAMED');

    final other = computer(said, [no]);
    await expectLater(
        wait(other.asking),
        throwsA(isA<ControllerRequestRefused>().having(
            (e) => e.reason, 'reason', contains('another key history'))));
  });

  test('"verified" without an identity, or unread, is not an answer', () async {
    for (final r in [
      {'opened': true, 'verified': true, 'agent_aid': ''},
      {'opened': false, 'verified': true, 'agent_aid': 'ENAMED'},
    ]) {
      final c = computer(said, [r]);
      WhatThisMachineWasTold? told;
      try {
        told = await wait(c.asking);
      } on ControllerRequestRefused catch (_) {}
      expect(told, isNull, reason: '$r');
    }
  });

  test('a computer that lost its code says to ask for a new one', () async {
    final c = computer(said, [409]);
    await expectLater(
        wait(c.asking),
        throwsA(isA<ControllerRequestRefused>()
            .having((e) => e.reason, 'reason', contains('ask for a new code'))));
  });

  test('the approval carries the note, and a renewal needs none', () async {
    final sent = <Map<String, dynamic>>[];
    final approving = ApprovingAMachineToActForYou(
        agentOrigin: agent,
        client: MockClient((req) async {
          sent.add(jsonDecode(req.body) as Map<String, dynamic>);
          return http.Response('{}', 200);
        }));
    for (final note in ['LOCKED', '']) {
      await approving.approve(
          machine: AMachineAsking(
              aid: 'BTHIS', publicKey: 'DTHIS', approvalNote: note,
              agentAid: note.isEmpty ? '' : 'EACME'),
          label: 'Study',
          grade: 'enrolled');
    }
    expect(sent[0]['approval_note'], 'LOCKED');
    expect(sent[0]['agent_aid'], 'EACME');
    expect(sent[1].containsKey('approval_note'), isFalse);
    expect(sent[1].containsKey('agent_aid'), isFalse);
  });
}
