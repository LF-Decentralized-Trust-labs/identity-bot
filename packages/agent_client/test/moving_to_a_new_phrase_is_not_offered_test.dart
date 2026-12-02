/// Each test here runs a real core, so it takes longer than the default 30
/// seconds.
@Timeout(Duration(minutes: 3))
library;

import 'dart:convert';

import 'package:agent_client/crypto/bip39.dart';
import 'package:agent_client/crypto/keys.dart';
import 'package:agent_client/services/key_math.dart';
import 'package:agent_client/services/local_core_keri_service.dart';
import 'package:agent_client/services/secure_key_store.dart';
import 'package:agent_client/services/the_key_events_this_device_makes.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:test/test.dart';

import 'support/a_core_that_misleads.dart';
import 'support/the_core.dart';

// The move of an identity to a new recovery phrase is not offered. It
// finishes without changing the root seed the device's core holds, so after
// it the key in force would come from words that seed does not match, and
// that device could write no backup and could never be recovered. So the
// client answers "not offered" having signed and kept nothing, and the core
// of a person's device refuses, by a stable code, a rotation that commits the
// identity to a key its stored seed does not derive.
void main() {
  late String bin;
  late KeyMath km;
  late ACore core;
  const old =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';
  const fresh =
      'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title';
  final oldSeed = Bip39.mnemonicToSeed(old.split(' '));
  final newSeed = Bip39.mnemonicToSeed(fresh.split(' '));

  setUpAll(() async {
    bin = await buildTheCore('phrase-move-core', dev: true);
    km = await keyMathOf(bin);
  });

  setUp(() async {
    FlutterSecureStorage.setMockInitialValues({});
    SecureKeyStore.holdPhraseWith(InMemoryPhraseHolder());
    SharedPreferences.setMockInitialValues({});
    movingToANewPhraseIsOffered = false;
    core = await anotherCore(bin, km);
  });

  tearDown(() async {
    movingToANewPhraseIsOffered = false;
    await core.close();
  });

  LocalCoreKeriService service() => LocalCoreKeriService(
      baseUrl: core.base, client: core.client, keyMath: km);

  Future<List<Map<String, dynamic>>> kel(String aid) async {
    final res = await http.get(Uri.parse('${core.base}/api/kel?name=$aid'),
        headers: const {'X-Local-Owner-Secret': ownerSecret});
    return [
      for (final e in (jsonDecode(res.body) as Map)['kel'] as List)
        Map<String, dynamic>.from(e as Map)
    ];
  }

  /// An identity founded and rotated once on the old phrase.
  Future<String> anIdentity() async {
    await SecureKeyStore.saveMnemonic(old.split(' '));
    final keri = service();
    final founded = await keri.inceptAid(name: 'me', code: old);
    await keri.rotateAid(name: founded.aid);
    return founded.aid;
  }

  test(
      'a move to a new phrase is answered "not offered", and signs and keeps '
      'nothing', () async {
    final aid = await anIdentity();
    final before = await kel(aid);

    await expectLater(service().moveToANewPhrase(words: fresh.split(' ')),
        throwsA(isA<MovingToANewPhraseIsNotOffered>()));
    await expectLater(service().finishMovingToANewPhrase(),
        throwsA(isA<MovingToANewPhraseIsNotOffered>()));

    expect(await kel(aid), hasLength(before.length),
        reason: 'nothing was added to the key log');
    expect(await SecureKeyStore.loadMnemonic(), old.split(' '));
    expect(await SecureKeyStore.loadPhraseMovingTo(), isNull,
        reason: 'no phrase is kept to move to');
    // The identity signs as it did.
    await service().rotateAid(name: aid);
    expect(await kel(aid), hasLength(before.length + 1));
  });

  test(
      'a move an earlier version kept, whose first step is not in the log, is '
      'dropped, and the identity goes on signing with the phrase in force',
      () async {
    final aid = await anIdentity();
    final before = await kel(aid);
    // What an earlier version left: the phrase it was moving to, kept, and
    // nothing of the move in the log.
    expect(await SecureKeyStore.savePhraseMovingTo(fresh.split(' ')), isTrue);

    await service().rotateAid(name: aid);

    expect(await kel(aid), hasLength(before.length + 1),
        reason: 'the identity signed with the phrase in force');
    expect(await SecureKeyStore.loadPhraseMovingTo(), isNull,
        reason: 'the move is dropped, not left to stop every signing');
    expect(await SecureKeyStore.loadMnemonic(), old.split(' '));
  });

  test(
      'the core of a person\'s device refuses a rotation that commits the '
      'identity to another phrase\'s key, and the identity goes on signing '
      'with its own', () async {
    final aid = await anIdentity();
    final log = await kel(aid);
    // The first step of a move, made by hand: it reveals the old phrase's
    // next key and commits to the new phrase's.
    final makes = TheKeyEventsThisDeviceMakes(core.client, core.base, km);
    Object? refused;
    try {
      await makes.moveToANewPhrase(oldSeed, newSeed,
          aid: aid,
          generation: 1,
          afterSn: 1,
          afterDigest: '${log[1]['d']}',
          toad: 0);
    } catch (e) {
      refused = e;
    }
    final refusal = refused is AnEventWasRefused
        ? refused.refusal
        : refused as KeyEventRefused?;
    expect(refusal, isNotNull, reason: 'the rotation was committed');
    expect(refusal!.code, KeyEventRefused.seedDoesNotMakeThisKey);
    expect(refusal.theSeedDoesNotMakeThisKey, isTrue);
    expect(refusal.statusCode, 409);

    final after = await kel(aid);
    expect(after, hasLength(log.length),
        reason: 'a refused rotation is not in the key log');
    expect(after.last['k'], [KeyManager.keyAt(oldSeed, 1).publicKeyEncoded]);
  });
}
