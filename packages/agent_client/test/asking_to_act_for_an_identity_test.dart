import 'dart:convert';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/a_controller_offering_itself.dart';
import 'package:agent_client/services/asking_to_act_for_an_identity.dart';
import 'package:agent_client/services/controller_signing_client.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// The machine's own half of asking to act for an identity.
///
/// Two questions of two different places, and the tests are mostly about
/// keeping them apart: what this computer OFFERS only the core beside it can
/// answer, and what it has BEEN GRANTED only the agent knows.
void main() {
  tearDown(() => AgentConfig.agentOrigin = '');

  const localCore = 'http://127.0.0.1:5050';
  const agent = 'https://box.example.test';

  group('a signed offer this computer can show', () {
    test('is signed by the core beside it, and never by the agent', () async {
      final asked = <http.Request>[];
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          asked.add(req);
          return http.Response(
              jsonEncode({
                'aid': 'BTHISMACHINE',
                'public_key': 'DTHISMACHINE',
                'protected_by': 'Apple Secure Enclave',
                'agent_origin': agent,
                'timestamp': '2026-09-05T00:00:00Z',
                'signature': '0BSIGNATURE',
              }),
              200);
        }),
      );

      final offer = await asking.aSignedOfferFor(agent);

      // Asked of the core beside this app — the only thing that can sign as
      // this machine — and never of the agent. The agent it will act for is
      // the body, because the signature binds the offer to it.
      expect(asked.single.method, 'POST');
      expect(asked.single.url.toString(), '$localCore/api/controller/offer');
      expect(
          (jsonDecode(asked.single.body) as Map)['agent_origin'], agent);
      expect(offer!.aid, 'BTHISMACHINE');
      expect(offer.protectedBy, 'Apple Secure Enclave');
      expect(offer.signature, '0BSIGNATURE');
    });

    test('is null on hardware that cannot act for an identity', () async {
      // 501, not 500: nothing is broken, this computer cannot do it. A screen
      // says so plainly rather than offering a button that will fail.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((_) async => http.Response('no enclave', 501)),
      );
      expect(await asking.aSignedOfferFor(agent), isNull);
    });

    test('an unsigned response is refused rather than shown', () async {
      // The owner's device accepts no offer without a signature — there is no
      // unsigned path — so failing here beats putting on screen a code that
      // cannot be trusted.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((_) async => http.Response(
            jsonEncode({'aid': 'BTHIS', 'public_key': 'DTHIS'}), 200)),
      );
      expect(asking.aSignedOfferFor(agent), throwsA(isA<Exception>()));
    });

    test('the scannable link carries every signed field, and round-trips', () {
      const offer = ControllerOffer(
        aid: 'BTHISMACHINE',
        publicKey: 'DTHISMACHINE',
        agentOrigin: agent,
        timestamp: '2026-09-05T00:00:00Z',
        signature: '0BSIGNATURE',
        protectedBy: 'TPM',
      );
      final link = Uri.parse(offer.toScannableLink());
      expect(link.scheme, 'identity-agent');
      expect(link.host, 'controller');
      // Every field the signature covers travels, because the owner's device
      // rebuilds the exact signed string to check it — drop one and it cannot.
      expect(link.queryParameters['aid'], 'BTHISMACHINE');
      expect(link.queryParameters['key'], 'DTHISMACHINE');
      expect(link.queryParameters['agent'], agent);
      expect(link.queryParameters['ts'], '2026-09-05T00:00:00Z');
      expect(link.queryParameters['sig'], '0BSIGNATURE');

      final back = ControllerOffer.parse(offer.toScannableLink());
      expect(back!.signature, '0BSIGNATURE');
      expect(back.agentOrigin, agent);
    });
  });

  group('what the agent says', () {
    test('is null while nobody has approved anything', () async {
      // The ordinary state before somebody picks up their phone. Not an error,
      // and not worth showing anybody as one.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          if (req.url.path == '/api/controller/sign') {
            return http.Response(
                jsonEncode({
                  'controller_aid': 'BTHISMACHINE',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200);
          }
          return http.Response('not authorised', 403);
        }),
      );
      expect(await asking.whatTheAgentSays(agent), isNull);
    });

    test('is an error, not "nobody has approved", when this machine cannot sign',
        () async {
      // An unsigned question is refused by the agent exactly like an unapproved
      // one, so the two must not be told apart by the agent's answer.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async => http.Response('no enclave', 501)),
      );
      await expectLater(
          asking.whatTheAgentSays(agent), throwsA(isA<ThisMachineCouldNotSign>()));
    });

    test('names the identity, and what this machine was approved as', () async {
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          if (req.url.path == '/api/controller/sign') {
            return http.Response(
                jsonEncode({
                  'controller_aid': 'BTHISMACHINE',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200);
          }
          return http.Response(
              jsonEncode({
                'aid': 'EMYIDENTITY',
                'label': 'my black box',
                'your_label': 'the study iMac',
                'your_grade': 'enrolled',
              }),
              200);
        }),
      );

      final told = await asking.whatTheAgentSays(agent);
      expect(told!.agentAid, 'EMYIDENTITY');
      expect(told.yourLabel, 'the study iMac');
      // What the person was actually asked: is this one you keep, or one you
      // are using for now.
      expect(told.theyAreKeepingIt, isTrue);
      expect(told.yourAuthorisationEnds, isNull);
      // An Identity Agent that does not say whether the grant stands is one
      // that predates saying.
      expect(told.yourGrantStands, isTrue);
    });

    test('a machine whose grant no longer stands is told why', () async {
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async => req.url.path == '/api/controller/sign'
            ? http.Response(
                jsonEncode({
                  'controller_aid': 'BTHISMACHINE',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200)
            : http.Response(
                jsonEncode({
                  'aid': 'EMYIDENTITY',
                  'your_grade': 'scoped',
                  'your_grant_stands': false,
                  'why_your_grant_does_not_stand':
                      "this machine's grant has been withdrawn",
                }),
                200)),
      );
      final told = await asking.whatTheAgentSays(agent);
      expect(told!.yourGrantStands, isFalse);
      expect(told.whyYourGrantDoesNotStand, contains('withdrawn'));
    });

    test('running out is nothing yet, not a failure', () async {
      var asked = 0;
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          if (req.url.path == '/api/controller/sign') {
            return http.Response(
                jsonEncode({
                  'controller_aid': 'BTHISMACHINE',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200);
          }
          asked++;
          return http.Response('not authorised', 403);
        }),
      );

      final told = await asking.waitUntilGranted(
        agent,
        every: const Duration(milliseconds: 1),
        until: const Duration(milliseconds: 20),
      );
      // The usual reason is that nobody has picked up their phone, so this is
      // "nothing yet" rather than something that went wrong.
      expect(told, isNull);
      expect(asked, greaterThan(0));
    });
  });

  /// The poll is signed AS THIS MACHINE, or the ceremony cannot finish.
  ///
  /// This is circular if it goes through the transport that decides for itself:
  /// that one picks the controller client only once the app already IS a
  /// controller, which is the state this call exists to reach. It would send the
  /// request unsigned, the Identity Agent would read it as not coming from a
  /// controller and refuse, and this method reports a refusal as "nobody has
  /// approved you yet" — so somebody could approve it on their phone and the
  /// computer would wait for ever, saying nothing was approved.
  ///
  /// Asserted on the headers that actually leave, because asserting the URL is
  /// what missed it: the request went to the right place carrying nothing.
  group('the poll proves who is asking', () {
    test('it asks this machine to sign, and sends what came back', () async {
      final sent = <http.BaseRequest>[];
      var askedToSign = false;

      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          sent.add(req);
          if (req.url.path == '/api/controller/sign') {
            askedToSign = true;
            expect(req.url.toString(),
                '$localCore/api/controller/sign',
                reason: 'the key is in THIS machine, so the signing is asked of '
                    'the core beside it and never of the Identity Agent');
            return http.Response(
                jsonEncode({
                  'controller_aid': 'BTHISMACHINE',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200);
          }
          return http.Response(jsonEncode({'aid': 'EMYIDENTITY'}), 200);
        }),
      );

      await asking.whatTheAgentSays(agent);

      final signRequest = sent.firstWhere(
          (r) => r.url.path == '/api/controller/sign') as http.Request;
      expect((jsonDecode(signRequest.body) as Map)['for'], '',
          reason: 'asking which identity this machine acts for must name '
              'nobody: the core would otherwise name whichever Identity Agent '
              'it was told about before, and this one would refuse it');

      expect(askedToSign, isTrue,
          reason: 'nothing asked this machine to sign, so the request went to '
              'the Identity Agent unsigned and would be refused for ever');

      final toTheAgent =
          sent.firstWhere((r) => r.url.toString().startsWith(agent));
      expect(toTheAgent.headers['X-IA-Controller-AID'], 'BTHISMACHINE');
      expect(toTheAgent.headers['X-IA-Controller-Sig'], '0BSIG');
      // Echoed from the core rather than formatted again: the moment is inside
      // the signature.
      expect(toTheAgent.headers['X-IA-Controller-Timestamp'],
          '2026-09-01T00:00:00Z');
    });

    test('it never asks whether this device adopted the agent', () async {
      // The fingerprint of the wrong client. Reaching for the adopted-machines
      // list means the transport chose "a machine this device owns" — which is
      // what happens when the choice is made from whether this app is already a
      // controller, and it is not one yet.
      final asked = <String>[];
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          asked.add(req.url.path);
          if (req.url.path == '/api/controller/sign') {
            return http.Response(
                jsonEncode({
                  'controller_aid': 'BTHISMACHINE',
                  'signature': '0BSIG',
                  'timestamp': '2026-09-01T00:00:00Z',
                }),
                200);
          }
          return http.Response(jsonEncode({'aid': 'EMYIDENTITY'}), 200);
        }),
      );

      await asking.whatTheAgentSays(agent);
      expect(asked, isNot(contains('/api/agents')));
    });
  });

  /// A machine that cannot sign is told so, rather than left waiting.
  ///
  /// The signing client sends unsigned when the core will not sign — by design,
  /// documented, and correct for its own purposes. From here that is
  /// indistinguishable from nobody having approved anything, so without this a
  /// machine whose enclave is locked waits the full ten minutes and then
  /// reports that nothing was approved, however many times somebody approved
  /// it. The person would go and check their phone, find they HAD approved it,
  /// and have nowhere to go from there.
  group('a machine that cannot sign', () {
    test('is told so before it waits on anything', () async {
      var reachedTheAgent = false;
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          if (req.url.path == '/api/controller/sign') {
            return http.Response('this computer has no usable enclave', 501);
          }
          reachedTheAgent = true;
          return http.Response('not authorised', 403);
        }),
      );

      await expectLater(
        asking.waitUntilGranted(agent,
            every: const Duration(milliseconds: 1),
            until: const Duration(milliseconds: 20)),
        throwsA(isA<Exception>()),
      );
      expect(reachedTheAgent, isFalse,
          reason: 'it waited on an Identity Agent that could never have '
              'recognised it, which reads to the person as nobody approving');
    });

    test('and the reason it gives is the one somebody can act on', () async {
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((_) async =>
            http.Response('the enclave is locked', 501)),
      );
      await expectLater(
        asking.confirmThisMachineCanSign(),
        throwsA(predicate((e) => '$e'.contains('the enclave is locked'))),
      );
    });
  });

  /// Which Identity Agent is at an address, and whether one is.
  ///
  /// Asked of the two routes a real agent answers to a stranger. Reaching for
  /// an owner-only route and reading its refusal as success accepts far too
  /// much: anything behind an access proxy, any server with a deny rule, any
  /// JSON endpoint returning an object without the field, and any OTHER
  /// person's agent all refuse identically — and the person then spends ten
  /// silent minutes waiting on a machine that was never going to answer.
  group('which agent is at an address', () {
    http.Client answering(Map<String, int> codes, {String body = '{}'}) =>
        MockClient((req) async =>
            http.Response(body, codes[req.url.path] ?? 404));

    test('a real Identity Agent is recognised by how it answers', () async {
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          if (req.url.path == '/api/health') {
            return http.Response(
                jsonEncode({'status': 'active', 'agent': 'keri-go'}), 200);
          }
          return http.Response('no', 404);
        }),
      );
      await asking.confirmAnAgentIsAt(agent);
    });

    test('a server that merely refuses is not an Identity Agent', () async {
      // The whole class an owner-only check accepted: an access proxy, a deny
      // rule, a relay that refuses unknown paths, somebody else's agent.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: answering({'/api/health': 403}),
      );
      expect(asking.confirmAnAgentIsAt(agent), throwsA(isA<Exception>()));
    });

    test('a JSON endpoint answering 200 is not an Identity Agent', () async {
      // The status alone is not enough: a great many things answer 200 at a
      // path they do not know. Far fewer describe themselves this way.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: answering({'/api/health': 200}, body: '{"status":"ok"}'),
      );
      expect(asking.confirmAnAgentIsAt(agent), throwsA(isA<Exception>()));
    });

    test('an HTML page is refused rather than parsed', () async {
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: answering({'/api/health': 200}, body: '<html>hello</html>'),
      );
      expect(asking.confirmAnAgentIsAt(agent), throwsA(isA<Exception>()));
    });
  });

  test('the scannable link names the Identity Agent being asked', () {
    // Without it the device holding the key posts the grant to its own core,
    // which on the ordinary arrangement is not the agent — and the computer
    // waits for a grant written somewhere else.
    const offer = ControllerOffer(
      aid: 'BTHIS',
      publicKey: 'DTHIS',
      agentOrigin: 'https://box.example.test',
      timestamp: '2026-09-05T00:00:00Z',
      signature: '0BSIG',
    );
    final link = Uri.parse(offer.toScannableLink());
    expect(link.queryParameters['agent'], 'https://box.example.test');
  });

  test('a wait stops when the screen that started it goes away', () async {
    // It used to go on asking every two seconds for the rest of its ten
    // minutes, against a client already closed, long after anybody was
    // watching. Nothing broke; it kept a machine busy for nobody.
    var asked = 0;
    final asking = AskingToActForAnIdentity(
      localCoreOrigin: localCore,
      client: MockClient((req) async {
        if (req.url.path == '/api/controller/sign') {
          return http.Response(
              jsonEncode({
                'controller_aid': 'B1',
                'signature': '0BSIG',
                'timestamp': '2026-09-01T00:00:00Z',
              }),
              200);
        }
        asked++;
        return http.Response('not authorised', 403);
      }),
    );

    final waiting = asking.waitUntilGranted(agent,
        every: const Duration(milliseconds: 5),
        until: const Duration(seconds: 30));

    await Future<void>.delayed(const Duration(milliseconds: 30));
    asking.dispose();
    final afterDispose = asked;

    // It returns rather than running out the clock.
    expect(await waiting.timeout(const Duration(seconds: 2)), isNull);
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(asked, lessThanOrEqualTo(afterDispose + 1),
        reason: 'it went on asking after being disposed');
  });

  /// The agent has to prove itself back.
  ///
  /// Everything else in the ceremony is this computer proving itself to the
  /// Identity Agent. Without this, the identity was whatever the agent said it
  /// was — written down, and believed by every later launch. Anything at that
  /// address could have named any identity.
  group('the identity at an address is checked, not taken on its word', () {
    test('a verified log answers with the key it puts in force', () async {
      Map<String, dynamic>? asked;
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((req) async {
          asked = jsonDecode(req.body) as Map<String, dynamic>;
          return http.Response(
              jsonEncode({
                'verified': true,
                'aid': 'EMYIDENTITY',
                'public_key': 'DTHEKEY',
              }),
              200);
        }),
      );

      expect(await asking.confirmThisIsReally('EMYIDENTITY', agent), 'DTHEKEY');
      // Asked of THIS computer's own core. Asking the agent to verify itself
      // is asking the thing under question to answer for itself.
      expect(asked!['aid'], 'EMYIDENTITY');
      // The address to check at is composed here rather than taken from the far
      // side: an address that names where to check itself is not a check.
      expect(asked!['oobi_url'], '$agent/oobi/EMYIDENTITY');
    });

    test('an unverified identity is refused, with what went wrong', () async {
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((_) async => http.Response(
            jsonEncode({
              'verified': false,
              'why': 'that key history did not check out',
            }),
            200)),
      );
      expect(
        asking.confirmThisIsReally('EMYIDENTITY', agent),
        throwsA(predicate(
            (e) => '$e'.contains('that key history did not check out'))),
      );
    });

    test('a log that checks out for somebody else is refused', () async {
      // The case the whole check exists for: something at the address answers,
      // its history is real, and it is not the identity that was claimed.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((_) async => http.Response(
            jsonEncode({
              'verified': true,
              'aid': 'ESOMEBODYELSE',
              'public_key': 'DTHEIRKEY',
            }),
            200)),
      );
      expect(
        asking.confirmThisIsReally('EMYIDENTITY', agent),
        throwsA(predicate((e) => '$e'.contains('ESOMEBODYELSE'))),
      );
    });

    test('a computer that cannot check refuses rather than shrugging', () async {
      // Not the same as "not verified". A machine with no engine cannot tell,
      // and an identity that cannot be checked must not be acted on.
      final asking = AskingToActForAnIdentity(
        localCoreOrigin: localCore,
        client: MockClient((_) async => http.Response('no engine', 501)),
      );
      expect(asking.confirmThisIsReally('EMYIDENTITY', agent),
          throwsA(isA<Exception>()));
    });
  });
}
