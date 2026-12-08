import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/services/key_math.dart';
import 'package:agent_client/services/signing_a_ceremony_rotation.dart';
import 'package:agent_client/services/the_ceremony_this_device_agreed_to.dart';
import 'package:agent_client/services/the_event_this_device_expects.dart';
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'support/a_witness.dart' show qb64;
import 'support/kel_events.dart';
import 'support/signing_with_seed.dart';
import 'support/the_core.dart';

// An owner's device reads what an ownership change is about, signs its one
// rotation only for the owners and terms its person agreed to, and passes
// what was agreed to its own Identity Agent, which checks the rules, signs
// and says where, or refuses with why. An organisation that swaps an owner
// gets no signature, and a refusal reaches the person in that Identity
// Agent's words.
void main() {
  late KeyMath km;
  setUpAll(() async {
    km = await keyMathOf(await buildTheCore('ceremony-device-core'));
  });

  String id(String w) => 'E${w.padRight(43, w[0])}';
  Uint8List seedOf(String w) => Uint8List.fromList(
      utf8.encode(w).followedBy(List.filled(32, 0)).take(32).toList());
  String keyOf(String w) =>
      qb64('D', Uint8List.fromList(ed.public(ed.newKeyFromSeed(seedOf(w))).bytes));

  const aid = 'EBoxIdentity000000000000000000000000000000';
  const prior = 'EPrior00000000000000000000000000000000000';
  // The organisation's establishment event the change starts from.
  const from = 'EFrom000000000000000000000000000000000000000';
  final alice = id('alice'), bob = id('bob');

  // The core's derivation runs as a process, so each one is made once.
  final pqDigests = <String, String>{};
  Future<String> pqDigest(String w) async => pqDigests[w] ??=
      (await km.postQuantumNext(seedOf(w))).digest;

  // The statement somebody brought in signed when they accepted, binding the
  // keys listed for them to this organisation at the event the change starts
  // from, in the one form (keys sorted). Whether their identity's signature
  // over it holds is the device's own Identity Agent's to check, so the
  // signature and log here stand in.
  Future<Map<String, Object?>> bindingOf(String who,
          {String? key, String? next, String organisation = aid, String priorSaid = from}) async =>
      {
        'statement': jsonEncode({
          'name': who,
          'organisation': organisation,
          'owner_aid': id(who),
          'owner_key': key ?? keyOf('${who}0'),
          'owner_next_digest': await km.nextKeyDigest(next ?? keyOf('${who}1')),
          'owner_next_post_quantum_digest': await pqDigest('${who}P1'),
          'prior_said': priorSaid,
          'prior_sn': '0',
          'role': 'an_owner_taking_part_binds_their_keys',
        }),
        'signature': 'a signature',
        'kel': [],
      };

  // The comparison code the person confirmed for each owner brought in: the
  // one this device's own Identity Agent worked out from their statement
  // (CoreService.checkTheOwnersBroughtIn), which matched the one that owner's
  // phone showed. That Identity Agent checks it again before it signs.
  final confirmed = {
    for (final who in ['bob', 'carol', 'mallory']) id(who): 'the code of $who'
  };

  // Alice was named before and reveals her key of generation 1; anybody else
  // is brought in with a first key, and the proof their identity gave.
  Future<Map<String, Object?>> owner(String who, String name,
          {bool existing = false, bool carried = false}) async =>
      {
        'name': name,
        'aid': id(who),
        'key': keyOf(existing ? '${who}1' : '${who}0'),
        // As a phone commits: the classical digest, then its post-quantum
        // partner, which the core's own code derives from a seed.
        'next': [
          await km.nextKeyDigest(keyOf(existing ? '${who}2' : '${who}1')),
          await pqDigest('${who}P1')
        ],
        'existing': existing,
        'carried': carried,
        'signed': false,
        'binding': existing ? null : await bindingOf(who),
      };

  /// The terms and the rotation the organisation's Identity Agent would offer.
  Future<(Map<String, Object?>, List<int>)> offer(
      {String second = 'bob',
      String? priorOf,
      List<Object?>? anchors,
      List<String> cuts = const [],
      int threshold = 2,
      List<String> removed = const [],
      bool machineInNext = false}) async {
    final o = [await owner('alice', 'Alice', existing: true), await owner(second, 'Bob')];
    final groups = [for (final x in o) (x['next'] as List).cast<String>()];
    final seals = anchors ?? [for (final x in o) {'i': x['aid'], 's': '0', 'd': x['aid']}];
    if (machineInNext) {
      groups[1] = [await km.nextKeyDigest(keyOf('box1')), groups[1][1]];
      o[1]['next'] = groups[1];
    }
    final raw = saidified({
      't': 'rot',
      'd': '',
      'i': aid,
      's': '1',
      'p': priorOf ?? prior,
      'kt': ['1', '0', '0'],
      'k': [keyOf('box1'), for (final x in o) x['key']],
      'nt': ceremonyNextThreshold(threshold, groups),
      'n': [for (final g in groups) ...g],
      'bt': '0',
      'br': cuts,
      'ba': [],
      'a': seals,
    });
    final said = (jsonDecode(utf8.decode(raw)) as Map)['d'];
    return ({
      'status': 'signing', 'stage': 'rot1', 'hand_over': false, 'threshold': threshold,
      'aid': aid, 'sn': '1', 'prior': priorOf ?? prior, 'd': said, 'from': from,
      'machine_key': keyOf('box1'), 'removed': removed, 'toad': '0',
      'cuts': cuts, 'adds': [], 'anchors': seals, 'owners': o,
    }, raw);
  }

  /// An organisation's Identity Agent that serves [terms] and the event, and records
  /// what it is sent.
  (MockClient, List<http.Request>) org(Map<String, Object?> terms, List<int> raw) {
    final seen = <http.Request>[];
    return (
      MockClient((r) async {
        seen.add(r);
        if (r.url.path.endsWith('ceremony-terms')) {
          return http.Response(jsonEncode(terms), 200);
        }
        if (r.url.path.endsWith('ceremony-event')) {
          return http.Response(
              jsonEncode({'stage': terms['stage'], 'raw_b64': base64Encode(raw), 'd': terms['d']}),
              200);
        }
        return http.Response(jsonEncode({'status': 'waiting_for_signatures'}), 202);
      }),
      seen
    );
  }

  /// A device whose own Identity Agent signs as Alice, at her place, recording
  /// what it was told was agreed, or refuses as [refusal] says.
  CeremonyDevice deviceOver(MockClient client, CeremonyAgreements agreements,
          {List<(int, List<String>)>? asked,
          List<Map<String, dynamic>?>? offers,
          List<List<Map<String, dynamic>>>? addedAsked,
          List<List<Map<String, dynamic>>>? revealedAsked,
          List<bool>? abandoning,
          CeremonyNotSigned? Function(List<int> raw, bool abandonEarlier)? refusal}) =>
      CeremonyDevice(
        client: client,
        km: km,
        agreements: agreements,
        signWithDeviceKey: (token,
            {required raw,
            required threshold,
            required removed,
            required added,
            required revealed,
            required machineOffer,
            required restoreOpening,
            required machineProposal,
            required replacement,
            required abandonEarlier}) async {
          asked?.add((threshold, removed));
          addedAsked?.add(added);
          revealedAsked?.add(revealed);
          offers?.add(machineOffer);
          abandoning?.add(abandonEarlier);
          final refused = refusal?.call(raw, abandonEarlier);
          if (refused != null) throw refused;
          return signingWithSeed(seedOf('alice1'), index: 1, ondex: 0)(Uint8List.fromList(raw));
        },
      );

  test('what the change says is read, and its being over is not an error', () async {
    final (t, raw) = await offer();
    final (client, _) = org(t, raw);
    final reading = await deviceOver(client, InMemoryCeremonyAgreements())
        .read('http://org', 'tok');
    expect(reading!.status, 'signing');
    final terms = reading.terms!;
    expect(terms.owners.map((o) => o.name), ['Alice', 'Bob']);
    expect(terms.handOver, isFalse);
    expect(terms.machineKey, keyOf('box1'));
    expect(terms.signedCount, 0);
    final none = MockClient((_) async => http.Response('', 404));
    expect(await deviceOver(none, InMemoryCeremonyAgreements()).read('http://org', 'tok'),
        isNull);
    final over = MockClient((_) async => http.Response('{"status":"applied"}', 200));
    final done = await deviceOver(over, InMemoryCeremonyAgreements()).read('http://org', 'tok');
    expect(done!.status, 'applied');
    expect(done.terms, isNull);
  });

  test('signs the rotation it agreed to, telling its Identity Agent the threshold and who is removed', () async {
    final (t, raw) = await offer(threshold: 1, removed: [id('dave')], anchors: null);
    final (client, seen) = org(t, raw);
    final asked = <(int, List<String>)>[];
    final out = await deviceOver(client, InMemoryCeremonyAgreements(), asked: asked)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    expect(out.status, 'waiting_for_signatures');
    expect(seen.where((r) => r.method == 'POST'), hasLength(1));
    expect(asked.single.$1, 1);
    expect(asked.single.$2, [id('dave')]);
  });

  test('the same rotation offered again is signed again, and nothing else for the change is', () async {
    final agreements = InMemoryCeremonyAgreements();
    final (t, raw) = await offer();
    await deviceOver(org(t, raw).$1, agreements)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    await deviceOver(org(t, raw).$1, agreements)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    for (final (why, other) in [
      ('other owners', await offer(second: 'mallory')),
      ('another threshold', await offer(threshold: 1)),
    ]) {
      final (client, seen) = org(other.$1, other.$2);
      final asked = <(int, List<String>)>[];
      await expectLater(
          deviceOver(client, agreements, asked: asked)
              .sign('http://org', 'tok', CeremonyTerms.fromJson(other.$1), me: alice, confirmedCodes: confirmed),
          throwsA(isA<CeremonyNotSigned>()),
          reason: why);
      expect(asked, isEmpty, reason: why);
      expect(seen.where((r) => r.method == 'POST'), isEmpty, reason: why);
    }
  });

  // Whether a different rotation for the same change may be signed is the
  // device's own Identity Agent's to say: it signs one rotation from each
  // establishment event of the organisation's log. Its refusal reaches the
  // person in its words, saying when they may abandon the earlier one, and
  // their confirmation is passed on.
  test('another rotation for the same change is refused by the Identity Agent, and the person may abandon the earlier one', () async {
    final agreements = InMemoryCeremonyAgreements();
    final (t, raw) = await offer();
    await deviceOver(org(t, raw).$1, agreements)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    final (u, other) = await offer(priorOf: 'E${'B' * 43}');
    CeremonyNotSigned? oneFromEachEvent(List<int> r, bool abandonEarlier) =>
        abandonEarlier || '$r' == '$raw'
            ? null
            : CeremonyNotSigned('this device already signed a different rotation from the establishment event',
                refusalCode: anotherRotationSignedFromThisEvent);
    final (client, seen) = org(u, other);
    final abandoning = <bool>[];
    await expectLater(
        deviceOver(client, agreements, abandoning: abandoning, refusal: oneFromEachEvent)
            .sign('http://org', 'tok', CeremonyTerms.fromJson(u), me: alice, confirmedCodes: confirmed),
        throwsA(isA<CeremonyNotSigned>()
            .having((e) => e.mayAbandonTheEarlier, 'may abandon', isTrue)
            .having((e) => e.reason, 'reason', contains('already signed a different rotation'))));
    expect(seen.where((r) => r.method == 'POST'), isEmpty);
    final out = await deviceOver(client, agreements, abandoning: abandoning, refusal: oneFromEachEvent)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(u), me: alice, confirmedCodes: confirmed, abandonEarlier: true);
    expect(out.status, 'waiting_for_signatures');
    expect(abandoning, [false, true]);
  });

  // The rules a rotation keeps (its shape, the owners brought in and their
  // proofs and codes, the machine's key and its attestation) are checked in
  // one place, the device's own Identity Agent. Whatever it refuses reaches
  // the person in its words, and nothing is sent to the organisation.
  test('a refusal by this device\u2019s Identity Agent reaches the person in its words, and nothing is sent', () async {
    for (final why in [
      'that rotation anchors something that is not an owner',
      'the comparison code confirmed for an owner brought in is not the code of the statement their identity signed',
      'this rotation names a new key for the organisation\u2019s machine, and no attestation of that key came with it',
    ]) {
      final (t, raw) = await offer();
      final (client, seen) = org(t, raw);
      await expectLater(
          deviceOver(client, InMemoryCeremonyAgreements(), refusal: (_, __) => CeremonyNotSigned(why))
              .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed),
          throwsA(isA<CeremonyNotSigned>()
              .having((e) => e.reason, 'reason', why)
              .having((e) => e.mayAbandonTheEarlier, 'may abandon', isFalse)),
          reason: why);
      expect(seen.where((r) => r.method == 'POST'), isEmpty, reason: why);
    }
  });

  test('an owner brought in is passed on with their own proof of the keys listed for them and the code confirmed', () async {
    final (t, raw) = await offer();
    // What the terms serve once Bob, brought in, has signed: passed on to
    // this device's own Identity Agent, which checks it before it signs.
    ((t['owners'] as List).last as Map)['rotation_signature'] = 'bobs-signature';
    final addedAsked = <List<Map<String, dynamic>>>[];
    final agreements = InMemoryCeremonyAgreements();
    await deviceOver(org(t, raw).$1, agreements, addedAsked: addedAsked)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    final bobs = ((t['owners'] as List).last as Map)['binding'] as Map;
    expect(addedAsked.single, [
      {...bobs, 'aid': bob, 'compared_code': confirmed[bob], 'rotation_signature': 'bobs-signature'}
    ]);
  });

  test('every other owner named now who takes part is passed on with the statement they signed with the key they reveal', () async {
    final (t, raw) = await offer();
    final owners = t['owners'] as List;
    // Alice, named now and taking part, bound her new pair with the key she
    // reveals; the terms serve that statement beside her.
    final alices = {'statement': '{"owner_aid":"$alice"}', 'signature': 'alices-signature', 'kel': null};
    (owners.first as Map)['binding'] = alices;
    final terms = CeremonyTerms.fromJson(t);
    expect(terms.revealed(bob), [
      {...alices, 'aid': alice}
    ]);
    // A device passes on nobody's statement for its own place: its own
    // Identity Agent makes those keys.
    expect(terms.revealed(alice), isEmpty);
    // A carried owner reveals nothing and binds nothing.
    (owners.first as Map)['carried'] = true;
    expect(CeremonyTerms.fromJson(t).revealed(bob), isEmpty);
    (owners.first as Map)['carried'] = false;
    final revealedAsked = <List<Map<String, dynamic>>>[];
    await deviceOver(org(t, raw).$1, InMemoryCeremonyAgreements(), revealedAsked: revealedAsked)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    expect(revealedAsked.single, isEmpty);
  });

  test('the codes confirmed are part of what is agreed', () async {
    final (t, _) = await offer();
    final terms = CeremonyTerms.fromJson(t);
    expect(CeremonyAgreement.of(terms, confirmed).differenceFrom(terms, confirmed), isNull);
    expect(CeremonyAgreement.of(terms, confirmed).differenceFrom(terms, {bob: '0000 0000 0000 0000 0000'}),
        contains('comparison codes'));
  });

  test('who the change brings in is part of what is agreed', () async {
    final (t, _) = await offer();
    final terms = CeremonyTerms.fromJson(t);
    final more = CeremonyTerms.fromJson({
      ...t,
      'owners': [...(t['owners'] as List), await owner('carol', 'Carol')],
    });
    expect(CeremonyAgreement.of(terms).differenceFrom(terms), isNull);
    expect(CeremonyAgreement.of(terms).differenceFrom(more), contains('brings in'));
  });

  test('will not sign as a device the terms do not name, or as an owner carried forward', () async {
    final (t, raw) = await offer();
    final (client, _) = org(t, raw);
    await expectLater(
        deviceOver(client, InMemoryCeremonyAgreements())
            .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: id('carol')),
        throwsA(isA<CeremonyNotSigned>()));
    final owners = (t['owners'] as List).cast<Map<String, Object?>>();
    owners.first['carried'] = true;
    final asked = <(int, List<String>)>[];
    await expectLater(
        deviceOver(client, InMemoryCeremonyAgreements(), asked: asked)
            .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed),
        throwsA(isA<CeremonyNotSigned>().having((e) => e.reason, 'reason', contains('carries you forward'))));
    expect(asked, isEmpty);
  });

  test('a rotation that is not the one the terms describe is not signed', () async {
    final (t, _) = await offer();
    final (_, other) = await offer(second: 'mallory');
    final (client, seen) = org(t, other);
    await expectLater(
        deviceOver(client, InMemoryCeremonyAgreements())
            .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed),
        throwsA(isA<CeremonyEventRefused>()));
    expect(seen.where((r) => r.method == 'POST'), isEmpty);
    expect(bob, isNotEmpty);
  });

  test('a threshold no set of the owners can meet is not signed', () async {
    final (t, raw) = await offer();
    t['threshold'] = 3;
    final (client, seen) = org(t, raw);
    await expectLater(
        deviceOver(client, InMemoryCeremonyAgreements())
            .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed),
        throwsA(isA<CeremonyNotSigned>()));
    expect(seen.where((r) => r.method == 'POST'), isEmpty);
  });

  // The machine's attestation of a key, as the organisation's Identity Agent
  // gives it with the terms. Whether it is there, of the key the rotation
  // names, and genuine is the device's own Identity Agent's to judge; the
  // front end passes it on unchanged.
  Map<String, Object?> offerOf(String key) =>
      {'public_key': key, 'backup_signing_key': 'AAAA', 'attestation': 'BBBB'};

  test('a new key for the machine is passed on with the machine\u2019s attestation of it', () async {
    final (t, raw) = await offer();
    t['new_machine_key'] = true;
    t['machine_offer'] = offerOf(keyOf('box1'));
    final offers = <Map<String, dynamic>?>[];
    final out = await deviceOver(org(t, raw).$1, InMemoryCeremonyAgreements(), offers: offers)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    expect(out.status, 'waiting_for_signatures');
    expect(offers.single, t['machine_offer']);
  });

  test('a routine change that keeps the machine\u2019s key sends no attestation', () async {
    final (t, raw) = await offer();
    final offers = <Map<String, dynamic>?>[];
    await deviceOver(org(t, raw).$1, InMemoryCeremonyAgreements(), offers: offers)
        .sign('http://org', 'tok', CeremonyTerms.fromJson(t), me: alice, confirmedCodes: confirmed);
    expect(offers.single, isNull);
  });

  test('a waiting machine replacing a lost one is passed on, and agreed to as that alone', () async {
    Future<(Map<String, Object?>, List<int>)> replacement() async {
      final (t, raw) = await offer();
      t['new_machine_key'] = true;
      t['machine_offer'] = offerOf(keyOf('box1'));
      t['replacement'] = {
        'organisation': aid,
        'offer': offerOf(keyOf('box1')),
      };
      return (t, raw);
    }

    final (t, raw) = await replacement();
    final terms = CeremonyTerms.fromJson(t);
    expect(terms.replacement!.organisation, aid);
    expect(terms.namesANewMachineKey, isTrue);
    final offers = <Map<String, dynamic>?>[];
    final agreements = InMemoryCeremonyAgreements();
    await deviceOver(org(t, raw).$1, agreements, offers: offers)
        .sign('http://org', 'tok', terms, me: alice, confirmedCodes: confirmed);
    expect(offers.single, t['machine_offer']);

    // Agreed to as a replacement, the same rotation offered as anything else
    // is not what the person agreed to.
    final (plain, plainRaw) = await offer();
    plain['new_machine_key'] = true;
    plain['machine_offer'] = offerOf(keyOf('box1'));
    await expectLater(
        deviceOver(org(plain, plainRaw).$1, agreements)
            .sign('http://org', 'tok', CeremonyTerms.fromJson(plain), me: alice, confirmedCodes: confirmed),
        throwsA(isA<CeremonyNotSigned>()));
  });
}
