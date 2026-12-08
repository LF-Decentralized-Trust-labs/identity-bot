import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/services/key_math.dart';
import 'package:agent_client/services/signing_a_ceremony_rotation.dart';
import 'package:agent_client/services/the_event_this_device_expects.dart';
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

import 'support/a_witness.dart' show qb64;
import 'support/kel_events.dart';
import 'support/signing_with_seed.dart';
import 'support/the_core.dart';

// An owner's device signs the one rotation an ownership change prepared only
// if it is exactly the one the device recorded the change as: the machine's
// key, then every owner's key in the order the terms give, each owner's pair,
// and the thresholds the rules make of them (ADR-087 Amendment 6). It returns
// its signature at the place its own Identity Agent gives it.
void main() {
  late KeyMath km;
  setUpAll(() async {
    km = await keyMathOf(await buildTheCore('ceremony-core'));
  });

  String id(String w) => 'E${w.padRight(43, w[0])}';
  Uint8List seedOf(String w) => Uint8List.fromList(
      utf8.encode(w).followedBy(List.filled(32, 0)).take(32).toList());
  String keyOf(String w) => qb64('D', Uint8List.fromList(ed.public(ed.newKeyFromSeed(seedOf(w))).bytes));

  const aid = 'EBoxIdentity000000000000000000000000000000';
  const prior = 'EPrior00000000000000000000000000000000000';
  final alice = id('alice'), bob = id('bob'), carol = id('carol');

  // Alice was named before and reveals her committed key; Bob is brought in;
  // Carol, where present, is carried forward as the log lists her.
  List<CeremonyOwner> owners({bool withCarol = false}) => [
        CeremonyOwner(aid: alice, key: keyOf('alice1'), next: [id('alicen'), id('alicepq')], existing: true),
        CeremonyOwner(aid: bob, key: keyOf('bob0'), next: [id('bobn'), id('bobpq')]),
        if (withCarol)
          CeremonyOwner(aid: carol, key: keyOf('carol0'), next: [id('caroln'), id('carolpq')], existing: true, carried: true),
      ];

  ExpectedEvent expectedAs(String me,
          {bool handOver = false, int threshold = 2, bool withCarol = false}) =>
      ExpectedEvent.asAnOwnerInACeremony(
          handOver: handOver,
          aid: aid,
          sn: 1,
          prior: prior,
          machineKey: handOver ? '' : keyOf('box1'),
          owners: owners(withCarol: withCarol),
          me: me,
          threshold: threshold);

  // The rotation the core prepares, built the way its code builds it.
  Map<String, Object?> rotation(
      {bool handOver = false, int threshold = 2, bool withCarol = false, Object? kt, List<String>? k}) {
    final o = owners(withCarol: withCarol);
    final groups = [for (final x in o) x.next];
    return {
      't': 'rot',
      'd': '',
      'i': aid,
      's': '1',
      'p': prior,
      'kt': kt ??
          (handOver
              ? (withCarol ? [for (final x in o) x.carried ? '0' : '1/$threshold'] : '$threshold')
              : ['1', for (final _ in o) '0']),
      'k': k ?? [if (!handOver) keyOf('box1'), for (final x in o) x.key],
      'nt': ceremonyNextThreshold(threshold, groups),
      'n': [for (final g in groups) ...g],
      'bt': '0',
      'br': [],
      'ba': [],
      'a': [],
    };
  }

  test('the rotation is the one expected, as every owner taking part, kept or handed over', () async {
    for (final handOver in [false, true]) {
      for (final me in [alice, bob]) {
        await expectedAs(me, handOver: handOver).requireIn(km, saidified(rotation(handOver: handOver)));
      }
    }
  });

  test('a hand-over that carries an owner forward gives each owner taking part a share', () async {
    final e = expectedAs(alice, handOver: true, withCarol: true);
    await e.requireIn(km, saidified(rotation(handOver: true, withCarol: true)));
    // The count form would let one owner's key reach a threshold of two
    // alongside a carried key nobody revealed.
    await expectLater(
        e.requireIn(km, saidified(rotation(handOver: true, withCarol: true, kt: '2'))),
        throwsA(isA<NotTheEventExpected>()));
  });

  test('a threshold that counts owners when each commits once and shares when it commits twice', () {
    expect(ceremonyNextThreshold(2, [['a'], ['b']]), '2');
    // Both must act: the plain form, which older KERI implementations read.
    expect(ceremonyNextThreshold(2, [['a', 'p'], ['b', 'q']]), [
      ['1', '1'],
      ['1', '1']
    ]);
    // One owner: one clause, written flat as KERI writes it.
    expect(ceremonyNextThreshold(1, [['a', 'p']]), ['1', '1']);
    // Any two of three: each owner a nested clause worth a half.
    expect(ceremonyNextThreshold(2, [['a', 'p'], ['b', 'q'], ['c', 'r']]), [
      {'1/2': ['1', '1']},
      {'1/2': ['1', '1']},
      {'1/2': ['1', '1']}
    ]);
  });

  test('each owner signs at its own place in k: one named before reveals, one brought in signs current-only', () {
    final a = expectedAs(alice), b = expectedAs(bob);
    expect([a.place!.index, a.place!.currentOnly], [1, false]);
    expect([b.place!.index, b.place!.currentOnly], [2, true]);
    final ha = expectedAs(alice, handOver: true);
    expect(ha.place!.index, 0);
  });

  test('is not expected where the terms break the rules', () {
    for (final (why, build) in <(String, ExpectedEvent Function())>[
      ('a threshold above the owners', () => expectedAs(alice, threshold: 3)),
      ('a threshold of none', () => expectedAs(alice, threshold: 0)),
      ('a carried owner asked to sign', () => expectedAs(carol, withCarol: true)),
      ('somebody the terms do not name', () => expectedAs(id('mallory'))),
      ('a hand-over to fewer owners than its threshold',
          () => expectedAs(alice, handOver: true, threshold: 3, withCarol: true)),
      ('an owner with no pair', () => ExpectedEvent.asAnOwnerInACeremony(
          handOver: false, aid: aid, sn: 1, prior: prior, machineKey: keyOf('box1'),
          owners: [CeremonyOwner(aid: alice, key: keyOf('alice1'), next: [id('alicen')], existing: true)],
          me: alice, threshold: 1)),
      ('one pair counted twice', () => ExpectedEvent.asAnOwnerInACeremony(
          handOver: false, aid: aid, sn: 1, prior: prior, machineKey: keyOf('box1'),
          owners: [
            CeremonyOwner(aid: alice, key: keyOf('alice1'), next: [id('alicen'), id('alicepq')], existing: true),
            CeremonyOwner(aid: bob, key: keyOf('bob0'), next: [id('alicen'), id('bobpq')]),
          ],
          me: alice, threshold: 1)),
    ]) {
      expect(build, throwsA(isA<ArgumentError>()), reason: why);
    }
  });

  final refused = <String, Map<String, Object?> Function()>{
    'a key of the core\'s own in place of an owner\'s': () =>
        rotation(k: [keyOf('box1'), keyOf('alice1'), keyOf('mallory')]),
    'the owners\' keys the wrong way round': () =>
        rotation(k: [keyOf('box1'), keyOf('bob0'), keyOf('alice1')]),
    'the machine\'s key left out': () => rotation(k: [keyOf('alice1'), keyOf('bob0')]),
    'the machine\'s key among the next keys': () =>
        {...rotation(), 'n': [id('boxnext'), ...rotation()['n'] as List]},
    'a threshold nobody agreed': () => {...rotation(), 'nt': '1'},
    'the machine given no signing weight': () => {...rotation(), 'kt': ['0', '1', '0']},
    'a seal nobody agreed': () => {
          ...rotation(),
          'a': [{'i': id('mallory'), 's': '0', 'd': id('mallory')}]
        },
  };
  refused.forEach((why, build) {
    test('a rotation with $why is not signed', () async {
      await expectLater(expectedAs(alice).requireIn(km, saidified(build())),
          throwsA(isA<NotTheEventExpected>()));
    });
  });

  group('the step a device takes', () {
    Future<(MockClient, List<http.Request>)> core(Map<String, Object?> fields) async {
      final raw = saidified(fields);
      final said = (jsonDecode(utf8.decode(raw)) as Map)['d'];
      final seen = <http.Request>[];
      return (
        MockClient((r) async {
          seen.add(r);
          if (r.method == 'GET') {
            return http.Response(
                jsonEncode({'stage': 'rot1', 'raw_b64': base64Encode(raw), 'd': said}), 200);
          }
          return http.Response(jsonEncode({'status': 'recorded', 'applied': true}), 201);
        }),
        seen
      );
    }

    test('signs what it agreed to and sends its signature with the event\'s digest', () async {
      final (client, seen) = await core(rotation());
      final out = await signTheCeremonyRotation(client, 'http://core', token: 'tok',
          stage: CeremonyStage.first,
          sign: signingWithSeed(seedOf('alice1'), index: 1, ondex: 0),
          km: km,
          expected: expectedAs(alice));
      expect(out.applied, isTrue);
      final sent = jsonDecode(seen.last.body) as Map;
      expect((sent['sigs'] as List).length, 1);
      expect(sent['d'], isNotEmpty);
    });

    test('signs nothing, and sends nothing, for a rotation it did not agree to', () async {
      final (client, seen) = await core(rotation(k: [keyOf('box1'), keyOf('mallory'), keyOf('bob0')]));
      await expectLater(
          signTheCeremonyRotation(client, 'http://core', token: 'tok',
              stage: CeremonyStage.first,
              sign: signingWithSeed(seedOf('alice1')),
              km: km,
              expected: expectedAs(alice)),
          throwsA(isA<CeremonyEventRefused>()));
      expect(seen.where((r) => r.method == 'POST'), isEmpty);
    });

    test('sends nothing when its own Identity Agent places its key elsewhere than the terms', () async {
      final (client, seen) = await core(rotation());
      await expectLater(
          signTheCeremonyRotation(client, 'http://core', token: 'tok',
              stage: CeremonyStage.first,
              sign: signingWithSeed(seedOf('alice1'), index: 2),
              km: km,
              expected: expectedAs(alice)),
          throwsA(isA<CeremonyEventRefused>()));
      expect(seen.where((r) => r.method == 'POST'), isEmpty);
    });
  });
}
