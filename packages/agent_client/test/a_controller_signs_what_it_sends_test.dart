import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:agent_client/crypto/owner_signature.dart';
import 'package:agent_client/services/controller_signing_client.dart';
import 'package:agent_client/services/the_core_is_settled.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

const _agent = 'https://agent.example.test';
const _localCore = 'http://127.0.0.1:49221';

/// A stand-in for this machine's core and the agent, in one handler, so a test
/// can see exactly what was asked of each.
class _Watched {
  final List<http.Request> toTheAgent = [];
  final List<Map<String, dynamic>> askedToSign = [];
  bool coreWillSign = true;

  late final _Split client = _Split(this);
}

/// Answers as this machine's core for one origin and as the agent for the rest,
/// so a test can see exactly what was asked of each.
class _Split extends http.BaseClient {
  _Split(this.w);
  final _Watched w;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final req = request as http.Request;
    if (req.url.toString().startsWith(_localCore)) {
      w.askedToSign.add(jsonDecode(req.body) as Map<String, dynamic>);
      if (!w.coreWillSign) {
        return _reply('{"error":"no hardware"}', 501);
      }
      final asked = w.askedToSign.last;
      return _reply(
        jsonEncode({
          'controller_aid': 'BThisMachine',
          'signature': '0BSignatureOverWhatWasAsked',
          'timestamp': '2026-08-31T12:00:00Z',
          // The core echoes the Identity Agent it signed for: the one asked
          // for, or the one it was told this app is a front end for.
          'for': asked.containsKey('for') ? asked['for'] : 'EToldToTheCore',
          // A core that signs for an origin echoes it, as it does the agent.
          if (asked.containsKey('origin')) 'origin': asked['origin'],
        }),
        200,
      );
    }
    w.toTheAgent.add(req);
    return _reply('{"ok":true}', 200);
  }

  http.StreamedResponse _reply(String body, int code) => http.StreamedResponse(
        Stream.value(utf8.encode(body)),
        code,
        headers: const {'content-type': 'application/json'},
      );
}

/// Answers every request from a function, so a test can script the core's
/// replies one by one.
class _Scripted extends http.BaseClient {
  _Scripted(this.answer);
  final (String, int) Function(http.Request) answer;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final (body, code) = answer(request as http.Request);
    return http.StreamedResponse(Stream.value(utf8.encode(body)), code);
  }
}

void main() {
  tearDown(TheCoreIsSettled.reset);

  test('what this computer is goes along only where its core says it',
      () async {
    for (final (said, sent) in [
      (',"form":"laptop"', 'laptop'),
      (',"form":""', null),
      ('', null), // a core from before it was said
    ]) {
      http.Request? sentOn;
      final c = ControllerSigningClient(
        agentOrigin: _agent,
        localCoreOrigin: () => _localCore,
        inner: _Scripted((r) {
          if (r.url.path == '/api/controller/sign') {
            return (
              '{"controller_aid":"B","signature":"0B","timestamp":"t"$said}',
              200
            );
          }
          sentOn = r;
          return ('{}', 200);
        }),
      );
      await c.get(Uri.parse('$_agent/api/controllers'));
      expect(sentOn!.headers['X-IA-Controller-Form'], sent);
    }
  });

  test('a request waits while the core is being started, then signs at the '
      'address it ended up at', () async {
    var core = _localCore;
    final askedAt = <String>[];
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => core,
      inner: _Scripted((r) {
        if (r.url.path == '/api/controller/sign') {
          askedAt.add(r.url.origin);
          return ('{"controller_aid":"B","signature":"0B","timestamp":"t"}', 200);
        }
        return ('{}', 200);
      }),
    );
    final starting = Completer<void>();
    final during = TheCoreIsSettled.during(() => starting.future);

    var done = false;
    final pending =
        c.get(Uri.parse('$_agent/api/profile')).whenComplete(() => done = true);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(done, isFalse, reason: 'a request was sent while the core was starting');
    expect(askedAt, isEmpty);

    core = 'http://127.0.0.1:50999'; // found on its real port
    starting.complete();
    await during;
    await pending;
    expect(askedAt, ['http://127.0.0.1:50999']);
  });

  test('a start that failed refuses the request with a reason, not a wait',
      () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent, localCoreOrigin: () => _localCore, inner: w.client);
    await expectLater(
        TheCoreIsSettled.during<void>(() async => throw StateError('no core')),
        throwsStateError);
    await expectLater(c.get(Uri.parse('$_agent/api/profile')),
        throwsA(isA<ThisMachineCouldNotSign>()));
    expect(w.toTheAgent, isEmpty);
    expect(w.askedToSign, isEmpty);
  });

  test('a core that never settles refuses after the wait instead of hanging',
      () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent,
        localCoreOrigin: () => _localCore,
        waitAtMost: const Duration(milliseconds: 50),
        inner: w.client);
    final never = Completer<void>();
    unawaited(TheCoreIsSettled.during(() => never.future));
    await expectLater(c.get(Uri.parse('$_agent/api/profile')),
        throwsA(isA<ThisMachineCouldNotSign>()));
    expect(w.toTheAgent, isEmpty);
    never.complete();
  });

  test('a request to anyone else does not wait for the core', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent, localCoreOrigin: () => _localCore, inner: w.client);
    final never = Completer<void>();
    unawaited(TheCoreIsSettled.during(() => never.future));
    await c.get(Uri.parse('https://someone-else.example.test/oobi/E1'));
    expect(w.toTheAgent, hasLength(1));
    never.complete();
  });
  test('a request to the agent carries this machine\'s signature', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    await c.post(Uri.parse('$_agent/api/employees/roles'), body: '{"a":1}');

    expect(w.toTheAgent, hasLength(1));
    final sent = w.toTheAgent.single;
    expect(sent.headers['X-IA-Controller-AID'], 'BThisMachine');
    expect(sent.headers['X-IA-Controller-Sig'], '0BSignatureOverWhatWasAsked');
    // Echoed from the core, never formatted again here: the moment is inside
    // the signature, so a second formatting that differs at all signs a string
    // the agent never sees.
    expect(sent.headers['X-IA-Controller-Timestamp'], '2026-08-31T12:00:00Z');
    // The digest the signature covers, so the agent checks the signature before
    // reading any of the body: Blake3 of the bytes that were sent.
    expect(sent.headers['X-IA-Body-Digest'],
        OwnerSignature.blake3QB64(utf8.encode('{"a":1}')));
  });

  test('the core is asked to sign the path and body actually being sent', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    await c.post(Uri.parse('$_agent/api/rotation?why=test'), body: '{"a":1}');

    expect(w.askedToSign, hasLength(1));
    final asked = w.askedToSign.single;
    expect(asked['method'], 'POST');
    // The path only. A signature over the full URL breaks the moment the same
    // agent is reached by another name, which is what a relay does.
    expect(asked['path'], '/api/rotation');
    expect(utf8.decode(base64.decode(asked['body_b64'] as String)), '{"a":1}');
  });

  test('every request names the Identity Agent it is for, so no other '
      'Identity Agent accepts a copy', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      agentAid: 'EThatIdentity',
      inner: w.client,
    );

    await c.get(Uri.parse('$_agent/api/profile'));

    expect(w.askedToSign.single['for'], 'EThatIdentity',
        reason: 'the core was not told which Identity Agent to sign for');
    expect(w.toTheAgent.single.headers['X-IA-Controller-For'], 'EThatIdentity',
        reason: 'the name inside the signature was not sent, so the Identity Agent '
            'checks a different string and refuses every request');
  });

  test('left unnamed, the core names the Identity Agent it was told about, and the '
      'header carries what the core signed', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    await c.get(Uri.parse('$_agent/api/profile'));

    expect(w.askedToSign.single.containsKey('for'), isFalse);
    expect(w.toTheAgent.single.headers['X-IA-Controller-For'], 'EToldToTheCore');
  });

  test('requests anywhere else are not signed, so this machine is not '
      'named to every stranger it looks up', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    await c.get(Uri.parse('https://someone-else.example.test/oobi/EWhoever'));

    expect(w.askedToSign, isEmpty,
        reason: 'the local core was asked to sign a request to a stranger');
    expect(w.toTheAgent.single.headers.containsKey('X-IA-Controller-AID'), isFalse);
  });

  test('a host that merely starts with the agent\'s name is not the agent', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    await c.get(Uri.parse('https://agent.example.test.attacker.test/api/profile'));

    expect(w.askedToSign, isEmpty,
        reason: 'a prefix match handed this machine\'s signature to another host');
  });

  test('when this machine will not sign, the request is refused and never '
      'reaches the agent', () async {
    final w = _Watched()..coreWillSign = false;
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    await expectLater(c.get(Uri.parse('$_agent/api/employees/roles')),
        throwsA(isA<ThisMachineCouldNotSign>()));

    expect(w.toTheAgent, isEmpty,
        reason: 'an unsigned request reached the agent, which can only answer '
            'it with a refusal that blames the person');
  });

  test('the refusal says why, in words a person can act on', () async {
    final w = _Watched()..coreWillSign = false;
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    try {
      await c.get(Uri.parse('$_agent/api/profile'));
      fail('expected a refusal');
    } on http.ClientException catch (e) {
      expect(e.message, contains('could not sign'));
      expect(e.message, contains('501'));
    }
  });

  test('a core that answers 200 with fields missing is not a signature', () async {
    for (final answer in [
      '{}',
      '{"controller_aid":"B","signature":"0B"}',
      '{"controller_aid":"B","timestamp":"t"}',
      '{"signature":"0B","timestamp":"t"}',
      'not json',
      '[1]',
    ]) {
      final sent = <http.Request>[];
      final c = ControllerSigningClient(
        agentOrigin: _agent,
        localCoreOrigin: () => _localCore,
        inner: _Scripted((r) {
          if (r.url.toString().startsWith(_localCore)) return (answer, 200);
          sent.add(r);
          return ('{}', 200);
        }),
      );

      await expectLater(c.get(Uri.parse('$_agent/api/profile')),
          throwsA(isA<ThisMachineCouldNotSign>()),
          reason: 'the core answered $answer');
      expect(sent, isEmpty, reason: 'sent unsigned after the core answered $answer');
    }
  });

  test('a core that cannot be reached refuses the request instead of '
      'sending it unsigned', () async {
    final sent = <http.Request>[];
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: _Scripted((r) {
        if (r.url.toString().startsWith(_localCore)) {
          throw const SocketException('connection refused');
        }
        sent.add(r);
        return ('{}', 200);
      }),
    );

    await expectLater(c.get(Uri.parse('$_agent/api/profile')),
        throwsA(isA<ThisMachineCouldNotSign>()));
    expect(sent, isEmpty);
  });

  test('a streamed body to the agent is signed too, not passed through', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
    );

    final streamed = http.StreamedRequest('POST', Uri.parse('$_agent/api/upload'))
      ..sink.add(utf8.encode('{"big":1}'))
      ..sink.close();
    await c.send(streamed);

    expect(w.toTheAgent.single.headers['X-IA-Controller-Sig'], isNotNull,
        reason: 'a streamed upload went to the agent unsigned');
    expect(utf8.decode(base64.decode(w.askedToSign.single['body_b64'] as String)),
        '{"big":1}');
    expect(w.toTheAgent.single.body, '{"big":1}',
        reason: 'what was signed is not what was sent');
  });

  test('a multipart upload reaches the agent signed and with its boundary',
      () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent, localCoreOrigin: () => _localCore, inner: w.client);
    final m = http.MultipartRequest('POST', Uri.parse('$_agent/api/upload'))
      ..fields['a'] = 'b'
      ..files.add(http.MultipartFile.fromBytes('f', [1, 2, 3], filename: 'f.bin'));
    await c.send(m);

    final sent = w.toTheAgent.single;
    final type = sent.headers['content-type'] ?? '';
    expect(type, startsWith('multipart/form-data; boundary='),
        reason: 'the body arrived without the boundary that delimits it');
    final boundary = type.split('boundary=').last;
    expect(sent.body, contains('--$boundary'));
    expect(sent.headers['X-IA-Controller-Sig'], isNotNull);
    expect(base64.decode(w.askedToSign.single['body_b64'] as String),
        sent.bodyBytes,
        reason: 'what was signed is not what was sent');
  });

  test('a second switch that starts while requests wait holds them too',
      () async {
    final asked = <String>[];
    var core = _localCore;
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => core,
      inner: _Scripted((r) {
        if (r.url.path == '/api/controller/sign') {
          asked.add(r.url.origin);
          return ('{"controller_aid":"B","signature":"0B","timestamp":"t"}', 200);
        }
        return ('{}', 200);
      }),
    );
    final first = Completer<void>();
    final firstSwitch = TheCoreIsSettled.during(() => first.future);
    final pending = [
      for (var i = 0; i < 3; i++) c.get(Uri.parse('$_agent/api/profile')),
    ];
    await Future<void>.delayed(const Duration(milliseconds: 20));

    // The first switch ends and the gate opens (its count reaches zero). Before
    // the waiting requests resume, another switch begins. The microtask queued
    // here runs after the one that ends the first switch and before the
    // waiters' wake-ups, which that ending queues.
    final second = Completer<void>();
    late final Future<void> secondSwitch;
    first.complete();
    scheduleMicrotask(() {
      secondSwitch = TheCoreIsSettled.during(() => second.future);
    });
    await firstSwitch;
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(asked, isEmpty,
        reason: 'a request went out in the middle of the second switch');

    core = 'http://127.0.0.1:50999';
    second.complete();
    await secondSwitch;
    await Future.wait(pending);
    expect(asked, ['http://127.0.0.1:50999', 'http://127.0.0.1:50999',
        'http://127.0.0.1:50999']);
  });

  test('nested switches open the gate only when the outer one ends', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent, localCoreOrigin: () => _localCore, inner: w.client);
    final outer = Completer<void>();
    final inner = Completer<void>();
    final done = TheCoreIsSettled.during(() async {
      await TheCoreIsSettled.during(() => inner.future);
      await outer.future;
    });
    final pending = c.get(Uri.parse('$_agent/api/profile'));
    inner.complete();
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(w.askedToSign, isEmpty,
        reason: 'the gate opened when the inner switch ended');
    outer.complete();
    await done;
    await pending;
    expect(w.askedToSign, hasLength(1));
  });

  test('it signs at the core\'s address now, not the one it was built with',
      () async {
    final asked = <String>[];
    var core = 'http://127.0.0.1:49221';
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => core,
      inner: _Scripted((r) {
        if (r.url.path == '/api/controller/sign') {
          asked.add(r.url.origin);
          return (
            '{"controller_aid":"B","signature":"0B","timestamp":"t"}',
            200
          );
        }
        return ('{}', 200);
      }),
    );

    await c.get(Uri.parse('$_agent/api/profile'));
    // The core restarted on another port, as it does when the first is held.
    core = 'http://127.0.0.1:50555';
    await c.get(Uri.parse('$_agent/api/profile'));

    expect(asked, ['http://127.0.0.1:49221', 'http://127.0.0.1:50555'],
        reason: 'the second request was signed by asking an address the core '
            'is no longer at');
  });

  test('an authentication level travels only with what vouched for it', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      inner: w.client,
      authentication: () async => VouchedAuthentication(
        level: 'high',
        at: DateTime.utc(2026, 8, 31, 11, 59),
        score: 88,
        vouchedBy: '0BTheRootDeviceSaysSo',
      ),
    );

    await c.post(Uri.parse('$_agent/api/rotation'), body: '{}');

    expect(w.askedToSign.single['auth_level'], 'high',
        reason: 'the level must be inside the signature, not beside it');
    expect(w.toTheAgent.single.headers['X-IA-Auth-Level-Vouched-By'],
        '0BTheRootDeviceSaysSo');
  });

  test('the request is signed for the origin it is going to, and says so', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent,
        localCoreOrigin: () => _localCore,
        signsTheOrigin: true,
        inner: w.client);
    await c.get(Uri.parse('$_agent/api/profile'));
    // Written in its one spelling, the port included, so the agent compares the
    // same text a signature was made over.
    expect(w.askedToSign.single['origin'], 'https://agent.example.test:443');
    expect(w.toTheAgent.single.headers['X-IA-Controller-Origin'],
        'https://agent.example.test:443');
  });

  test('a core that signed the older form sends no origin header', () async {
    final sent = <http.Request>[];
    final c = ControllerSigningClient(
      agentOrigin: _agent,
      localCoreOrigin: () => _localCore,
      signsTheOrigin: true,
      inner: _Scripted((r) {
        if (r.url.path == '/api/controller/sign') {
          return ('{"controller_aid":"B","signature":"0B","timestamp":"t"}', 200);
        }
        sent.add(r);
        return ('{}', 200);
      }),
    );
    await c.get(Uri.parse('$_agent/api/profile'));
    expect(sent.single.headers.containsKey('X-IA-Controller-Origin'), isFalse);
  });

  test('an agent address that cannot be written as an origin is refused, not sent '
      'in the form that names none', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: 'ftp://agent.example.test',
        localCoreOrigin: () => _localCore,
        signsTheOrigin: true,
        inner: w.client);
    await expectLater(c.get(Uri.parse('ftp://agent.example.test/api/profile')),
        throwsA(isA<ThisMachineCouldNotSign>()));
    expect(w.askedToSign, isEmpty);
    expect(w.toTheAgent, isEmpty);
  });

  test('by default the origin is not signed, so an agent built before it still '
      'accepts the request', () async {
    final w = _Watched();
    final c = ControllerSigningClient(
        agentOrigin: _agent, localCoreOrigin: () => _localCore, inner: w.client);
    await c.get(Uri.parse('$_agent/api/profile'));
    expect(w.askedToSign.single.containsKey('origin'), isFalse);
    expect(w.toTheAgent.single.headers.containsKey('X-IA-Controller-Origin'), isFalse);
  });
}
