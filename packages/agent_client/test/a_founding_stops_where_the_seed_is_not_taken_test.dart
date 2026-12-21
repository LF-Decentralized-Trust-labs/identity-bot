import 'dart:typed_data';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/crypto/bip39.dart';
import 'package:agent_client/services/key_math.dart';
import 'package:agent_client/services/root_seed_handoff.dart';
import 'package:agent_client/services/the_key_events_this_device_makes.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

/// Key arithmetic that must not be reached: a founding whose seed the core
/// did not take derives and signs nothing.
class _NoKeyMath implements KeyMath {
  final List<String> asked = [];
  @override
  Future<Map<String, dynamic>> run(String op, Map<String, dynamic> request) {
    asked.add(op);
    throw StateError('key arithmetic was asked for ($op)');
  }
}

// A founding hands the seed over first, and stops where the core of this
// device does not take it: nothing is prepared, signed or committed, and the
// core's reason is thrown. The core records an identity only where the seed
// it holds makes the key, so a founding that went on would be refused at its
// commit, after the person had been shown words for it.
void main() {
  final seed = Bip39.mnemonicToSeed(
      [...List.filled(23, 'abandon'), 'art']);

  for (final refusal in [
    (409, '{"error":"a different root seed is already established on this agent",'
        '"code":"a_different_root_seed_is_established"}'),
    (409, '{"error":"The recovery words held here do not make this root seed",'
        '"code":"the_words_held_do_not_make_this_seed"}'),
    (400, '{"error":"seed must be the 64 bytes a recovery phrase makes"}'),
  ]) {
    test('a founding stops where the core answers ${refusal.$1}: ${refusal.$2}',
        () async {
      final asked = <String>[];
      final client = MockClient((req) async {
        asked.add(req.url.path);
        if (req.url.path == '/api/keystore/root-seed') {
          return http.Response(refusal.$2, refusal.$1);
        }
        return http.Response('{}', 200);
      });
      final km = _NoKeyMath();
      final makes =
          TheKeyEventsThisDeviceMakes(client, 'http://127.0.0.1:${AgentConfig.desktopPort}', km);
      await expectLater(makes.found(Uint8List.fromList(seed)),
          throwsA(isA<RootSeedNotEstablished>()));
      expect(asked, ['/api/keystore/root-seed'],
          reason: 'nothing but the handover was asked of the core');
      expect(km.asked, isEmpty, reason: 'nothing was derived or signed');
    });
  }
}
