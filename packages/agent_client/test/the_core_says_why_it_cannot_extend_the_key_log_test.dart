import 'dart:convert';

import 'package:agent_client/services/core_service.dart';
import 'package:agent_client/services/the_key_is_not_held_by_the_core.dart';
import 'package:test/test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

// What the core answers where it does not hold the identity's key, as its
// writeKeyNotHeldHere writes it.
const reason = "This identity's key is not held by this Identity Agent: it is on your device or in your app. "
    "This Identity Agent doesn't make this event itself; the app that holds the key makes it, "
    'signing it before it is added.';

http.Response refused() => http.Response(jsonEncode({'error': 'key_not_held_here', 'details': reason}), 409);

void main() {
  test('the core\'s reason for refusing reaches the person, word for word', () async {
    // A core that refuses to add to the identity's key log, as it answers any
    // route that would.
    Object? thrown;
    try {
      refusedByTheCore(refused(), 'Credential issuance failed');
    } catch (e) {
      thrown = e;
    }
    expect(thrown, isA<KeyNotHeldByTheCore>());
    // What a screen shows is the exception as a string: the reason itself,
    // not a generic failure or a status code.
    expect(thrown.toString(), reason);
  });

  test('any other refusal still says what the core said', () {
    Object? thrown;
    try {
      refusedByTheCore(http.Response(jsonEncode({'error': 'something else'}), 500), 'Rotation failed');
    } catch (e) {
      thrown = e;
    }
    expect(thrown, isNot(isA<KeyNotHeldByTheCore>()));
    expect(thrown.toString(), contains('something else'));
  });

  // The two forms a refusal takes: a sentence with details, and a code with a
  // detail. A guardianship is refused as every credential is.
  test('why, and what to do, reaches the person from every route that issues', () async {
    const notWhole = "nothing was issued, because this identity's key log lacks an event";
    const ownerOnly = 'a credential of the schema "Guardianship" is issued only for the owner of this identity';
    for (final (code, body, said) in [
      (409, {'error': "The key log isn't whole", 'details': notWhole}, "Exception: The key log isn't whole: $notWhole"),
      (403, {'error': 'not_authorized', 'detail': ownerOnly, 'reason': 'owner_only'}, 'Exception: $ownerOnly'),
    ]) {
      final core = CoreService(
          inner: MockClient((_) async => http.Response(jsonEncode(body), code)));
      for (final ask in [
        () => core.createGuardianship(type: 'minor_child', dependentName: 'Sam', hostingType: 'cloud'),
        () => core.issueCredential(schemaSaid: 'Eschema', holderAid: 'Eholder', claims: {'a': 'b'}),
      ]) {
        await expectLater(ask(), throwsA(predicate((e) => e.toString() == said, said)));
      }
    }
  });
}
