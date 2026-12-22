import 'dart:convert';

import 'package:test/test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/root_seed_handoff.dart';

/// BIP39's published twenty-four words for all zeros: a handover derives the seed
/// from a recovery phrase, and words that are not one derive nothing.
final aPhrase = [...List.filled(23, 'abandon'), 'art'];

void main() {
  test('handoff posts the standard BIP39 seed to the local keystore', () async {
    late Uri capturedUri;
    late Map<String, dynamic> capturedBody;
    final client = MockClient((req) async {
      capturedUri = req.url;
      capturedBody = jsonDecode(req.body) as Map<String, dynamic>;
      return http.Response('{"status":"stored"}', 201);
    });

    final ok = await RootSeedHandoff.register(
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art'
          .split(' '),
      baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
      client: client,
    );

    expect(ok, isTrue);
    expect(capturedUri.path, '/api/keystore/root-seed');
    final seedHex = base64Decode(capturedBody['seed_b64'] as String)
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    // The BIP39 reference vector for this phrase — proves the Dart derivation
    // matches the core's Go derivation byte-for-byte.
    expect(
      seedHex,
      '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70'
      '5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840',
    );
  });

  test('a handoff the core refuses is thrown with the core\'s reason', () async {
    final client = MockClient((req) async => http.Response(
        '{"error":"a different root seed is already established on this agent"}',
        409));
    await expectLater(
      RootSeedHandoff.register(
        aPhrase,
        baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
        client: client,
      ),
      throwsA(isA<RootSeedNotEstablished>()
          .having((e) => e.statusCode, 'statusCode', 409)
          .having((e) => e.message, 'message',
              contains('a different root seed is already established'))),
    );
  });

  test('a core that cannot be reached is thrown, not reported as false',
      () async {
    final client =
        MockClient((req) async => throw http.ClientException('refused'));
    await expectLater(
      RootSeedHandoff.register(
        aPhrase,
        baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
        client: client,
      ),
      throwsA(isA<RootSeedNotEstablished>()
          .having((e) => e.statusCode, 'statusCode', isNull)),
    );
  });

  test('a core that is not on this device is sent nothing and is not a failure',
      () async {
    var asked = false;
    final client = MockClient((req) async {
      asked = true;
      return http.Response('{}', 201);
    });
    final ok = await RootSeedHandoff.register(aPhrase,
        baseUrl: 'https://elsewhere.example', client: client);
    expect(ok, isFalse);
    expect(asked, isFalse);
  });

  test('the refusal code is the core saying this device cannot protect the seed, and is thrown', () async {
    final client = MockClient((req) async => http.Response(
        '{"error":"this phone\'s secure hardware is not available to this app yet, so nothing was written","code":"root_seed_refused"}',
        412));
    await expectLater(
      RootSeedHandoff.register(
        aPhrase,
        baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}',
        client: client,
      ),
      throwsA(isA<RootSeedRefused>().having((e) => e.message, 'message',
          contains('secure hardware is not available'))),
    );
  });

  test('a 412 without the refusal code is not the refusal, and is still thrown', () async {
    // A rotation-required recovery, a front-end arm and a guardianship refusal
    // are 412 as well; none of them is the core refusing the root seed.
    for (final body in ['', '{"error":"Rotation required"}', 'not json']) {
      final client = MockClient((req) async => http.Response(body, 412));
      await expectLater(
        RootSeedHandoff.register(aPhrase,
            baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}', client: client),
        throwsA(isA<RootSeedNotEstablished>()
            .having((e) => e.statusCode, 'statusCode', 412)),
        reason: body,
      );
    }
  });

  test('the refusal code with a status that is not 412 is still the refusal', () async {
    final client = MockClient((req) async => http.Response(
        '{"error":"refused","code":"root_seed_refused"}', 400));
    await expectLater(
      RootSeedHandoff.register(aPhrase,
          baseUrl: 'http://127.0.0.1:${AgentConfig.desktopPort}', client: client),
      throwsA(isA<RootSeedRefused>()),
    );
  });
}
