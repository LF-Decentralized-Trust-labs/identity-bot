import 'dart:convert';
import 'dart:typed_data';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:http/http.dart' as http;
import '../crypto/bip39.dart';
import '../crypto/event_seal.dart';
import '../crypto/keys.dart';
import 'key_math.dart';
import 'keri_service.dart';
import 'recovering_this_identity.dart';
import 'secure_key_store.dart';
import 'the_event_this_device_expects.dart' show sameContent;
import 'the_identity_this_device_holds.dart';
import 'the_key_events_this_device_makes.dart';
import 'the_key_state_this_device_reads.dart';
import 'the_witnesses_a_founding_names.dart';
import 'the_witnesses_of_this_devices_events.dart';
import 'the_key_in_force.dart';
import 'the_key_is_not_held_by_the_core.dart';
import 'the_agent_this_app_talks_to.dart';

/// The top-level fields of a credential this device asks for: version,
/// identifier, issuer, schema and attribute block. Registry, edges and rules
/// are not asked for, so none is accepted.
const _credentialFieldsAsked = {'v', 'd', 'i', 's', 'a'};

/// How far a credential's time of issue may be from this device's clock.
const _issuedWithin = Duration(minutes: 5);

/// The one form the core writes a time in: RFC 3339, to the microsecond at
/// most, with an explicit offset or Z. Without an offset a time is read as this
/// device's local time, which a reader in another zone reads differently; the
/// other forms Dart's parser takes (a space for the T, compact digits, a signed
/// expanded year, nanoseconds) are not what the core writes.
final _issuedAtForm = RegExp(
    r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$');

/// [dt] read as a time of issue, or null where it is not one: the form above,
/// with every field in range. Dart's parser rolls a value out of range over
/// (17:80 becomes 18:20, 30 February becomes 2 March) rather than refusing it.
DateTime? _issuedAt(String dt) {
  if (!_issuedAtForm.hasMatch(dt)) return null;
  int at(int from) => int.parse(dt.substring(from, from + 2));
  final year = int.parse(dt.substring(0, 4));
  final month = at(5), day = at(8), hour = at(11), minute = at(14);
  final second = at(17);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  if (day < 1 || DateTime.utc(year, month, day).day != day) return null;
  if (!dt.endsWith('Z')) {
    final offset = dt.length - 5;
    if (at(offset) > 14 || at(offset + 3) > 59) return null;
  }
  return DateTime.tryParse(dt);
}

/// The move to a new recovery phrase was asked for, and it is not offered.
/// Nothing was signed and nothing was kept.
class MovingToANewPhraseIsNotOffered implements Exception {
  @override
  String toString() => 'moving this identity to a new recovery phrase is not '
      'offered: the device\'s Identity Agent would go on holding the root '
      'seed of the first phrase, could write no backup and could not be '
      'recovered';
}

/// A move to a new recovery phrase that an earlier version began, and whose
/// first step is in the identity's log, is not finished by this version. The
/// new phrase's keys control the identity, this device's Identity Agent holds
/// the old phrase's seed, and so this device signs nothing more for the
/// identity. The phrase moved to is kept. Where the move's second step is in
/// the log, the identity is recovered with the new phrase; where only its
/// first is, this version recovers it with neither phrase (ADR-061
/// Amendment 4).
class AMoveAnEarlierVersionBeganIsNotFinished implements Exception {
  @override
  String toString() => 'an earlier version began moving this identity to a new '
      'recovery phrase, and the new phrase\'s keys now control it. This version '
      'does not finish the move, and this device cannot sign for the identity. '
      'Keep both phrases: where the move\'s second step reached the identity\'s '
      'log, the new phrase recovers it; where only its first step did, this '
      'version cannot recover it with either phrase';
}

/// Whether the move to a new recovery phrase is offered. It is not: see
/// [LocalCoreKeriService.moveToANewPhrase]. Nothing turns it on. It is a
/// variable so that the move's own steps stay compiled and analysed until the
/// move is designed again, and a test of that work can turn it on.
@visibleForTesting
bool movingToANewPhraseIsOffered = false;

/// KERI against the Identity Agent core running on this machine.
///
/// Named for what it talks to rather than what kind of computer it is on,
/// because it turned out to be right for both. It was DesktopOnDeviceKeriService
/// while mobile had a KERI engine of its own — a Rust library that generated a
/// random key instead of deriving one from the recovery phrase it was given,
/// and held it in memory. Mobile now uses this, against the core running inside
/// the app, so there is one KERI implementation everywhere and the key comes
/// from the words on every platform.
class LocalCoreKeriService extends KeriService {
  final String _baseUrl;
  final http.Client _client;

  /// [keyMath] is how this app runs the core's key arithmetic (a phone's
  /// bridge, or the core binary on a desktop). Founding, rotating and
  /// interacting need it; without it they refuse rather than fall back.
  LocalCoreKeriService({String? baseUrl, http.Client? client, this.keyMath})
      // Where the KEYS are, which is not always this computer.
      //
      // Stateful KERI operations always run on the engine local to the keys —
      // that invariant is about the KEYS, not about this process. When the
      // identity lives on a sealed machine, that machine's engine is the local
      // one and this installation is only the front end.
      : _baseUrl = baseUrl ?? TheAgentThisAppTalksTo.origin,
        _client = client ?? TheAgentThisAppTalksTo.clientFor(baseUrl);

  /// Where this service sends, for a caller checking it is pointed at the
  /// identity rather than at whichever core happens to be on this machine.
  String get baseUrl => _baseUrl;

  final KeyMath? keyMath;

  /// How this device makes the founding of its identity, sending it to
  /// [witnesses] as well as to its core.
  TheKeyEventsThisDeviceMakes _makesFounding(
          TheWitnessesOfThisDevicesEvents witnesses) =>
      TheKeyEventsThisDeviceMakes(_client, _baseUrl, _km,
          held: _held, witnesses: witnesses);

  KeyMath get _km {
    final km = keyMath;
    if (km == null) {
      throw StateError(
          'this app has not given the client the core\'s key arithmetic (KeyMath), '
          'so it cannot check an event before signing it, and signs nothing');
    }
    return km;
  }

  final _held = TheIdentityThisDeviceHolds();

  /// How this device makes the events of [aid] after reading its key state:
  /// sending each to the witnesses whose addresses it holds, and reading the
  /// key state again from the copies when the log moves under it.
  Future<TheKeyEventsThisDeviceMakes> _makesFor(Uint8List seed) async {
    final h = await _held.read();
    return TheKeyEventsThisDeviceMakes(_client, _baseUrl, _km,
        held: _held,
        witnesses: TheWitnessesOfThisDevicesEvents(
            _client, _km, KnownWitnesses(h?.witnessAddresses ?? const {})),
        readTheKeyState: (_) async => (await _readTheCopies(seed)).now,
        // The stage, from the key state as this device reads it: its own record
        // where it made the newest establishment event, otherwise what the
        // copies of the log (or, for an identity founded before the record, its
        // core) say.
        readTheKeysInForce: (_) async => (await _keyState(seed)).now);
  }

  /// The key state of this device's identity for the phrase whose BIP39 seed
  /// is [seed], read without any owner route (ADR-061 section 9): from this
  /// device's own record, or from verified copies of the log.
  ///
  /// An identity whose establishment events this device has not recorded
  /// (one founded before it kept a record) is read as it was before, from the
  /// core that holds it, with any event an earlier version left unsigned
  /// finished first; then from verified copies where they can be read. Once
  /// this device records an establishment event of its own, its record
  /// answers.
  Future<VerifiedKeyState> _keyState(Uint8List seed) async {
    final h = await _held.read();
    if (h == null || h.establishment == null) {
      // The record is made to name the identity inside finishStrandedEvents,
      // once the log has been checked to be this phrase's (whenTheLogIsChecked),
      // and not from an identifier the core gave before that.
      final legacy = await _keys.finishStrandedEvents(seed);
      try {
        return await _readTheCopies(seed);
      } on TheWitnessesDoNotSay {
        return VerifiedKeyState(
            aid: legacy.aid,
            establishment: (
              sn: int.parse('${legacy.establishment['s']}', radix: 16),
              digest: '${legacy.establishment['d']}'
            ),
            keyInForce: KeyManager.publicKeyAt(seed, legacy.index),
            keysInForce: [KeyManager.publicKeyAt(seed, legacy.index)],
            generation: legacy.index,
            tip: (sn: legacy.nextSequenceNumber - 1, digest: legacy.tipDigest),
            // The witnesses and threshold the identity has, as its core
            // keeps them; the threshold travels into the next rotation, so it
            // is never set to nothing because copies could not be read.
            witnesses: WitnessSet(
                [
                  for (final w
                      in (legacy.establishment['b'] as List? ?? const []))
                    '$w'
                ],
                int.tryParse('${legacy.establishment['bt'] ?? '0'}',
                        radix: 16) ??
                    0),
            fromItsOwnRecord: false,
            corroborated: false);
      }
    }
    try {
      return await TheKeyStateThisDeviceReads(_client, _km, _baseUrl,
              held: _held)
          .read(seed);
    } on TheWitnessesDoNotSay {
      // Read again taking the core's own copy only where no witness can be
      // asked at all; otherwise the witnesses' silence stands.
      if (h.witnessAddresses.isNotEmpty) rethrow;
      return _readTheCopies(seed);
    }
  }

  /// The key state read from the copies. Where this device knows no witness
  /// address (an identity founded before it kept them), the Identity Agent's
  /// own copy is all there is to read, and the result says it is not
  /// corroborated.
  Future<VerifiedKeyState> _readTheCopies(Uint8List seed) async {
    final h = await _held.read();
    return TheKeyStateThisDeviceReads(_client, _km, _baseUrl, held: _held)
        .readTheCopies(seed,
            acceptTheCoreAlone: h == null || h.witnessAddresses.isEmpty);
  }

  /// The key state of this device's identity, refusing one whose key in
  /// force is not yet this phrase's: only step 2 of a move to it may be
  /// signed then.
  Future<VerifiedKeyState> _keyInForce(Uint8List seed) async {
    final state = await _keyState(seed);
    if (state.movingToThisPhrase) {
      throw StateError('the identity is moving to this recovery phrase and the '
          'move is not finished, so nothing but its last step is signed');
    }
    return state;
  }

  late final TheKeyInForce _keys = TheKeyInForce(_client, _baseUrl,
      keyMath: keyMath,
      // The key state an event signed late follows is read from the record,
      // which needs to name the identity: pinned once its log is checked.
      whenTheLogIsChecked: (aid) async {
        final h = await _held.read();
        if (h == null) await _held.holds(aid);
      },
      // What this device knows of its witnesses; none where it holds none.
      witnessesThisDeviceKnows: () async {
        final h = await _held.read();
        if (h == null || h.witnesses.isEmpty) {
          return null;
        }
        return WitnessSet(h.witnesses, h.toad);
      },
      // What an event signed late follows is read from this device's record or
      // the identity's witnesses, as the key state is for any other event.
      readTheKeyState: (seed) =>
          TheKeyStateThisDeviceReads(_client, _km, _baseUrl, held: _held)
              .read(seed));
  @override
  AgentEnvironment get environment => AgentEnvironment.desktop;

  @override
  Future<InceptionResult> inceptAid({
    required String name,
    required String code,
    Future<void> Function(String aid)? whenPrepared,
  }) async {
    // Prepared by the core, checked here against the founding this phrase
    // makes, reserved, signed and committed: the core adds nothing this
    // device did not sign (TheKeyEventsThisDeviceMakes). It names the
    // witnesses the core proposes that answer in their own name, and this
    // device sends the founding to them itself.
    final seed = Bip39.mnemonicToSeed(code.split(' '));
    try {
      // The founding hands the seed to the core before anything else, and
      // stops on anything but a success (TheKeyEventsThisDeviceMakes.found).
      final chosen =
          await TheWitnessesAFoundingNames(_client, _baseUrl, _km).choose();
      final founded = await _makesFounding(TheWitnessesOfThisDevicesEvents(
              _client, _km, KnownWitnesses(chosen.addresses)))
          .found(seed,
              witnesses: chosen.witnesses,
              toad: chosen.toad,
              whenPrepared: whenPrepared);
      return InceptionResult(
        aid: founded.aid,
        publicKey: KeyManager.publicKeyAt(seed, 0),
        kel: '',
        created: DateTime.now().toIso8601String(),
        cesrSignature: founded.signatures.first,
        rawBytesB64: founded.bytesB64,
        witnesses: chosen.witnesses,
        witnessThreshold: chosen.toad,
        unwitnessedBecause: chosen.unwitnessed,
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// The CESR form of a raw base64 signature that is handed back rather than
  /// put on a key event (a payload, a presentation), written by keymath
  /// unindexed (0B): the form the core's verifiers read against a bare public
  /// key, which refuse an indexed one. Empty where it could not be written.
  Future<String> _cesrEncode(String rawSigB64) async {
    try {
      return await _km.unindexedEd25519Signature(base64Decode(rawSigB64));
    } catch (_) {
      return '';
    }
  }

  /// Moves this device's identity to the phrase [words] (ADR-061 section 10),
  /// for when the phrase in force may be in somebody else's hands.
  ///
  /// Two rotations. The first reveals the old phrase's next key and commits to
  /// the new phrase's keys; the second, made with the new phrase as a recovery
  /// rotation after the first, reveals the new phrase's first key and
  /// supersedes any interaction a holder of the old phrase signed in between.
  /// The new phrase is kept beside the old one once step 1 is prepared and
  /// checked and before it is signed, so a core that refuses step 1 leaves
  /// nothing kept and the identity signs as it did; it replaces the old only
  /// once the second rotation is in the log, so a move interrupted between the
  /// two is finished by [finishMovingToANewPhrase] and never strands the
  /// identity.
  ///
  /// The new phrase's messaging keys are not anchored by the move: the
  /// identity keeps the keyset it is reached on until its keys are replaced.
  ///
  /// NOT OFFERED. It answers [MovingToANewPhraseIsNotOffered], having signed
  /// and kept nothing ([movingToANewPhraseIsOffered]). The move finishes
  /// without changing the root seed the device's core holds, so after it the
  /// key in force would come from words that seed does not match: that device
  /// could write no backup and could never be recovered, and its core refuses
  /// the rotation. It is offered again once the core replaces its seed in the
  /// same act and every relationship is moved onto the new phrase's keys.
  Future<RotationResult> moveToANewPhrase({required List<String> words}) async {
    if (!movingToANewPhraseIsOffered) throw MovingToANewPhraseIsNotOffered();
    final old = await SecureKeyStore.loadMnemonic();
    if (old == null)
      throw Exception('No identity keys found in secure storage.');
    if (old.join(' ') == words.join(' ')) {
      throw ArgumentError('the new phrase is the phrase in force');
    }
    final pending = await SecureKeyStore.loadPhraseMovingTo();
    if (pending != null && pending.join(' ') != words.join(' ')) {
      throw StateError('a move to another phrase is under way; it is finished '
          'first');
    }
    return _finishMove(words);
  }

  /// Finishes a move to a new phrase, from wherever it stands: step 1 not
  /// yet in the log, step 2 not yet in it, or both in and only the phrase in
  /// force left to change. Anything this device signed and its core never
  /// acknowledged is committed first. Every signing path calls this first
  /// while a move is under way, so the old phrase signs nothing else meanwhile.
  ///
  /// Where the old phrase no longer controls the identity (somebody holding
  /// it moved first, to keys of their own), the move cannot happen: the record
  /// of it is dropped and [TheOldPhraseNoLongerControlsTheIdentity] is thrown.
  Future<RotationResult> finishMovingToANewPhrase() async {
    if (!movingToANewPhraseIsOffered) throw MovingToANewPhraseIsNotOffered();
    final words = await SecureKeyStore.loadPhraseMovingTo();
    if (words == null) throw StateError('no move to a new phrase is under way');
    return _finishMove(words);
  }

  Future<RotationResult> _finishMove(List<String> words) async {
    final old = await SecureKeyStore.loadMnemonic();
    if (old == null)
      throw Exception('No identity keys found in secure storage.');
    final oldSeed = Bip39.mnemonicToSeed(old);
    final newSeed = Bip39.mnemonicToSeed(words);
    try {
      return await _finishMoveWith(oldSeed, newSeed, words);
    } finally {
      oldSeed.fillRange(0, oldSeed.length, 0);
      newSeed.fillRange(0, newSeed.length, 0);
    }
  }

  Future<RotationResult> _finishMoveWith(
      Uint8List oldSeed, Uint8List newSeed, List<String> words) async {
    await _finishSignedDuringAMove();

    VerifiedKeyState state;
    try {
      state = await _keyState(newSeed);
    } on TheKeyInForceIsNotThisPhrases {
      // Step 1 is not in the log: the old phrase's keys are in force and
      // commit to its own next key. Step 1 is made now.
      await _stepOne(oldSeed, newSeed, words);
      state = await _keyState(newSeed);
    }

    String signature = '';
    if (state.movingToThisPhrase) {
      final makes = await _makesFor(newSeed);
      final step2 = await makes.rotate(newSeed,
          aid: state.aid,
          generation: 0,
          afterSn: state.establishment.sn,
          afterDigest: state.establishment.digest,
          toad: state.witnesses.toad,
          witnessedBy: state.witnesses,
          recovery: true,
          afterStepOneOfAMove: true);
      signature = step2.signatures.first;
    }
    // The messaging keys came from the old phrase, so whoever holds it can
    // read the identity's messages: they are replaced with the new phrase's
    // first keyset before the move counts as finished, so a replacement that
    // fails leaves the move under way, and the next signing tries it again.
    await _replaceMessagingKeysWith(newSeed, generation: 0);
    if (!await SecureKeyStore.finishMovingToThePhrase(words)) {
      throw StateError('the new phrase could not be made the phrase in force; '
          'the move is in the log and both phrases are still kept');
    }
    return RotationResult(
      aid: state.aid,
      newPublicKey: KeyManager.publicKeyAt(newSeed, 1),
      kel: '',
      cesrSignature: signature,
    );
  }

  /// Step 1 of a move, made with the old phrase at the key state the copies
  /// say is in force. Where somebody else holding the old phrase rotated
  /// first, it is made once more after their rotation; where they moved the
  /// identity to keys of their own, the move is dropped.
  Future<void> _stepOne(
      Uint8List oldSeed, Uint8List newSeed, List<String> words) async {
    for (var tries = 0;; tries++) {
      final VerifiedKeyState state;
      try {
        state = await _keyInForce(oldSeed);
      } on TheKeyInForceIsNotThisPhrases {
        await SecureKeyStore.clearPhraseMovingTo();
        throw TheOldPhraseNoLongerControlsTheIdentity();
      }
      final makes = await _makesFor(oldSeed);
      try {
        await makes.moveToANewPhrase(oldSeed, newSeed,
            aid: state.aid,
            generation: state.generation,
            afterSn: state.tip.sn,
            afterDigest: state.tip.digest,
            toad: state.witnesses.toad,
            witnessedBy: state.witnesses,
            // Kept once the core has prepared step 1 and it has been checked,
            // before the old keys sign it: a step 1 the core refuses at prepare,
            // or that is not the one expected, keeps nothing and leaves the
            // identity able to sign. One refused at commit, after it was signed,
            // stops all signing until it is let go, as any signed-then-refused
            // key event does.
            beforeSigning: () async {
          if (!await SecureKeyStore.savePhraseMovingTo(words)) {
            throw StateError('the new phrase could not be kept safely, so '
                'the move did not start');
          }
        });
        return;
      } on TheKeyInForceIsNotThisPhrases {
        await SecureKeyStore.clearPhraseMovingTo();
        throw TheOldPhraseNoLongerControlsTheIdentity();
      } on TheLogKeepsMoving catch (e) {
        if (!e.rotatedElsewhere || tries > 0) rethrow;
        await _held.forgetTheTip();
      }
    }
  }

  /// Commits what this device signed and its core never acknowledged. An
  /// interaction the core refused for good is left for step 2, which
  /// supersedes it and marks it dead.
  Future<void> _finishSignedDuringAMove() async {
    final h = await _held.read();
    if (h == null) return;
    final makes = TheKeyEventsThisDeviceMakes(_client, _baseUrl, _km,
        held: _held,
        witnesses: TheWitnessesOfThisDevicesEvents(
            _client, _km, KnownWitnesses(h.witnessAddresses)));
    try {
      await makes.finishSigned(h.aid,
          witnessedBy: WitnessSet(h.witnesses, h.toad));
    } on AnEventWasRefused catch (e) {
      if (e.reservation.t != 'ixn') rethrow;
    }
  }

  /// Replaces this device's identity's messaging keys with the next
  /// generation of its phrase (ADR-061 section 8), and returns that
  /// generation: the keyset is derived on this device, the core is handed its
  /// seed and must return the same anchor, and an interaction anchors it. The
  /// earlier keys still open messages sent to them until counterparties have
  /// read the replacement.
  ///
  /// For an identity whose messaging keys are not its phrase's: founded before
  /// the fixed branch, recovered from a phrase it moved to, or moved to a new
  /// phrase. The generation after the last one the log anchors is used, or 0
  /// where the log anchors none of this phrase's.
  Future<int> replaceMessagingKeys() async {
    await _finishAnyMoveUnderWay();
    final mnemonic = await SecureKeyStore.loadMnemonic();
    if (mnemonic == null)
      throw Exception('No identity keys found in secure storage.');
    final seed = Bip39.mnemonicToSeed(mnemonic);
    try {
      return await _replaceMessagingKeysWith(seed);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  Future<int> _replaceMessagingKeysWith(Uint8List seed,
      {int? generation}) async {
    final copies = await _readTheCopies(seed);
    final anchored = [
      for (final e in copies.log?.events ?? const <LoggedEvent>[])
        ...e.messagingKeysets
    ];
    var g = generation;
    if (g == null) {
      final last = anchored.isEmpty
          ? null
          : await RecoveringThisIdentity.messagingGenerationOf(
              _km, seed, anchored.last);
      g = last == null ? 0 : last + 1;
    }

    final messagingSeed = KeyManager.slip10Ed25519(seed, KeyPaths.messaging(g));
    final Map<String, dynamic> anchor;
    try {
      anchor = await _km.messagingKeySet(messagingSeed);
      final res =
          await _client.post(Uri.parse('$_baseUrl/api/keystore/messaging-seed'),
              headers: const {'Content-Type': 'application/json'},
              body: jsonEncode({
                'seed_hex': [
                  for (final b in messagingSeed)
                    b.toRadixString(16).padLeft(2, '0')
                ].join()
              }));
      if (res.statusCode < 200 || res.statusCode > 299) {
        throw Exception('the core would not take the messaging keys '
            '(${res.statusCode}): ${res.body}');
      }
      final held = (jsonDecode(res.body) as Map)['anchor'];
      if (RecoveringThisIdentity.canonicalJson(held) !=
          RecoveringThisIdentity.canonicalJson(anchor)) {
        throw StateError('the core holds messaging keys other than the ones '
            'this phrase derives, so they are not anchored');
      }
    } finally {
      messagingSeed.fillRange(0, messagingSeed.length, 0);
    }
    // Already the keyset the log anchors last (a replacement whose answer was
    // lost, finished again): the core now holds it, and it is not anchored
    // twice.
    if (anchored.isNotEmpty &&
        RecoveringThisIdentity.canonicalJson(anchored.last) ==
            RecoveringThisIdentity.canonicalJson(anchor)) {
      return g;
    }

    var state = await _keyInForce(seed);
    final makes = await _makesFor(seed);
    if ((await makes.finishSigned(state.aid, witnessedBy: state.witnesses))
        .isNotEmpty) {
      state = await _keyInForce(seed);
    }
    await makes.interact(seed,
        aid: state.aid,
        generation: state.generation,
        afterSn: state.tip.sn,
        afterDigest: state.tip.digest,
        anchors: [anchor],
        witnessedBy: state.witnesses);
    return g;
  }

  /// Settles a move to a new phrase under way, before anything is signed.
  ///
  /// Where the move is offered it is finished. It is not offered
  /// ([movingToANewPhraseIsOffered]), so a move an earlier version kept is
  /// settled here instead, and never left to refuse every signing for good:
  ///
  ///   - Its first step is not in the identity's log: the phrase in force
  ///     still controls the identity, and its core's seed still makes the key.
  ///     The move is dropped (the phrase kept to move to is forgotten) and the
  ///     identity signs as it did. Nothing it signed is lost: a first step
  ///     signed and never committed is refused by the core, as any event its
  ///     seed does not make, and is let go as any refused event is.
  ///   - Its first step is in the log: the new phrase's keys control the
  ///     identity, and this device's core, whose seed is the old phrase's,
  ///     signs nothing more for it. The phrase moved to is kept, since it is
  ///     what controls the identity, and [AMoveAnEarlierVersionBeganIsNotFinished]
  ///     says so.
  Future<void> _finishAnyMoveUnderWay() async {
    final words = await SecureKeyStore.loadPhraseMovingTo();
    if (words == null) return;
    if (movingToANewPhraseIsOffered) {
      await finishMovingToANewPhrase();
      return;
    }
    final old = await SecureKeyStore.loadMnemonic();
    if (old == null) {
      throw Exception('No identity keys found in secure storage.');
    }
    final oldSeed = Bip39.mnemonicToSeed(old);
    try {
      final state = await _keyState(oldSeed);
      if (!state.movingToThisPhrase) {
        await SecureKeyStore.clearPhraseMovingTo();
        return;
      }
    } on TheKeyInForceIsNotThisPhrases {
      // The old phrase's keys are no longer in force.
    } finally {
      oldSeed.fillRange(0, oldSeed.length, 0);
    }
    throw AMoveAnEarlierVersionBeganIsNotFinished();
  }

  @override
  Future<RotationResult> rotateAid({required String name}) async {
    await _finishAnyMoveUnderWay();
    final mnemonic = await SecureKeyStore.loadMnemonic();
    if (mnemonic == null) {
      throw Exception('No identity keys found in secure storage.');
    }
    final seed = Bip39.mnemonicToSeed(mnemonic);
    try {
      // The keys are this app's identity's, so only it can be rotated with them.
      var state = await _keyInForce(seed);
      final aid = state.aid;
      if (name != aid) {
        throw ArgumentError.value(name, 'name',
            'the identity held here is $aid, and only it can be rotated with this phrase');
      }
      final makes = await _makesFor(seed);
      // What this device signed and the core never acknowledged goes first, so
      // this rotation builds on a log that verifies.
      if ((await makes.finishSigned(aid, witnessedBy: state.witnesses))
          .isNotEmpty) {
        state = await _keyInForce(seed);
      }
      // The rotation reveals the key the last establishment event committed to
      // (generation n + 1), signs with it, and commits to n + 2; the witness
      // threshold stays as it is.
      final rotated = await makes.rotate(seed,
          aid: aid,
          generation: state.generation,
          afterSn: state.tip.sn,
          afterDigest: state.tip.digest,
          toad: state.witnesses.toad,
          witnessedBy: state.witnesses);
      return RotationResult(
        aid: aid,
        newPublicKey: KeyManager.publicKeyAt(seed, state.generation + 1),
        kel: '',
        cesrSignature: rotated.signatures.first,
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  @override
  Future<InteractResult> interactAid({
    required String name,
    List<Map<String, String>> sealData = const [],
  }) async {
    await _finishAnyMoveUnderWay();
    final mnemonic = await SecureKeyStore.loadMnemonic();
    if (mnemonic == null) {
      throw Exception('No identity keys found in secure storage.');
    }
    final seed = Bip39.mnemonicToSeed(mnemonic);
    try {
      var state = await _keyInForce(seed);
      final makes = await _makesFor(seed);
      if ((await makes.finishSigned(state.aid, witnessedBy: state.witnesses))
          .isNotEmpty) {
        state = await _keyInForce(seed);
      }
      final done = await makes.interact(seed,
          aid: state.aid,
          generation: state.generation,
          afterSn: state.tip.sn,
          afterDigest: state.tip.digest,
          anchors: sealData,
          witnessedBy: state.witnesses);
      return InteractResult(
        aid: done.aid,
        said: done.digest,
        sequenceNumber: done.sn,
        cesrSignature: done.signatures.first,
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// The key event log of the identity held under [name], as the core serves
  /// it: the parsed events and the bytes each was published as. The core
  /// answers with a list of events, not text; this once returned that list as
  /// a String and failed at runtime for every caller.
  @override
  Future<KeyEventLog> getCurrentKel({required String name}) =>
      _keys.keyLog(name);

  @override
  Future<bool> verifySignature({
    required List<int> data,
    required String signature,
    required String publicKey,
  }) async {
    final response = await _client.post(
      Uri.parse('$_baseUrl/api/verify'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'data': base64Encode(data),
        'signature': signature,
        'public_key': publicKey,
      }),
    );

    if (response.statusCode == 200) {
      final json = jsonDecode(response.body);
      return json['valid'] == true;
    } else {
      return false;
    }
  }

  @override
  Future<CredentialIssuanceResult> issueCredential({
    required Map<String, dynamic> claims,
    required String schemaSaid,
    String holderAid = '',
    String name = '',
  }) async {
    // The core builds the credential and adds nothing. This device checks it is
    // the credential it asked for, has the interaction that anchors exactly it
    // prepared, checked, signed and committed like any other event it makes
    // (TheKeyEventsThisDeviceMakes, which checks the interaction with
    // ExpectedEvent), and only then asks the core to keep the credential.
    await _finishAnyMoveUnderWay();
    final mnemonic = await SecureKeyStore.loadMnemonic();
    if (mnemonic == null) {
      throw Exception('No identity keys found in secure storage.');
    }
    final seed = Bip39.mnemonicToSeed(mnemonic);
    try {
      var state = await _keyInForce(seed);
      final makes = await _makesFor(seed);
      // What this device signed and the core never acknowledged goes first, so
      // the anchor extends a log that verifies.
      if ((await makes.finishSigned(state.aid, witnessedBy: state.witnesses))
          .isNotEmpty) {
        state = await _keyInForce(seed);
      }

      final response = await _client.post(
        Uri.parse('$_baseUrl/api/credential/prepare'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'claims': claims,
          'schema_said': schemaSaid,
          'holder_aid': holderAid,
        }),
      );
      if (response.statusCode != 200) {
        refusedByTheCore(response, 'Credential issuance failed');
      }
      final json = jsonDecode(response.body) as Map<String, dynamic>;
      final acdcB64 = json['acdc_json_b64'] as String? ?? '';
      final credential = await _credentialAsked(
          acdcB64, json['acdc_said'], state.aid, claims, schemaSaid, holderAid);

      // The seal is worked out here, from the credential's digest as this
      // device computed it, never taken from the core: for a credential issued
      // outside a registry it is the identifier twice, which is also what a
      // delegator's approval of a delegate looks like, so a digest the core
      // chose would be a delegation approved.
      final done = await makes.interact(seed,
          aid: state.aid,
          generation: state.generation,
          afterSn: state.tip.sn,
          afterDigest: state.tip.digest,
          anchors: [eventSeal(credential.said, '0', credential.said)],
          witnessedBy: state.witnesses);

      final recorded = await _client.post(
        Uri.parse('$_baseUrl/api/credential/record'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'acdc_json_b64': acdcB64, 'ixn_said': done.digest}),
      );
      if (recorded.statusCode != 200 && recorded.statusCode != 201) {
        refusedByTheCore(recorded, 'The credential was anchored but not kept');
      }
      return CredentialIssuanceResult(
        acdcSaid: credential.said,
        acdcJsonB64: acdcB64,
        ixnRawBytesB64: done.bytesB64,
        ixnSaid: done.digest,
        sequenceNumber: done.sn,
        cesrSignature: done.signatures.first,
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// The credential in [acdcB64], read with the core's own parser, required to
  /// be exactly what was asked for: issued by [aid], under [schemaSaid], to
  /// [holderAid] (none where none was named), with the claims asked for, a
  /// time of issue, and nothing else; no registry and no edges, which this
  /// device did not ask for; and its identifier the digest of its bytes, which
  /// is also what the core said it was.
  Future<CheckedCredential> _credentialAsked(
      String acdcB64,
      Object? saidSaid,
      String aid,
      Map<String, dynamic> claims,
      String schemaSaid,
      String holderAid) async {
    final CheckedCredential c;
    try {
      c = await _km.checkCredential(base64Decode(acdcB64));
    } on KeyMathRefused catch (e) {
      throw NotTheCredentialAsked('the core returned a credential that is not '
          'well formed: ${e.reason}');
    } on FormatException {
      throw NotTheCredentialAsked('the core returned no credential');
    }
    String? wrong;
    if (c.issuer != aid) {
      wrong = 'it is issued by ${c.issuer}, not $aid';
    } else if (c.schema != schemaSaid) {
      wrong = 'it is of the schema ${c.schema}, not $schemaSaid';
    } else if (c.recipient != holderAid) {
      wrong = 'it is issued to "${c.recipient}", not "$holderAid"';
    } else if (c.registry.isNotEmpty || c.hasEdges) {
      wrong = 'it names a registry or edges, which were not asked for';
    } else if (c.fields == null) {
      // Without the list nothing is known of what else the credential carries.
      wrong = 'the core\'s engine did not say which fields it carries, so '
          'none can be ruled out';
    } else if (c.fields!.any((f) => !_credentialFieldsAsked.contains(f))) {
      // A rules block, a salt or a field nobody knows is terms this device
      // anchors without the person having seen them.
      final extra = c.fields!.where((f) => !_credentialFieldsAsked.contains(f));
      wrong = 'it carries a field that was not asked for: ${extra.join(', ')}';
    } else if (saidSaid != c.said) {
      wrong = 'its identifier is ${c.said}, not the $saidSaid the core said';
    } else {
      // The attribute block holds its own digest, the recipient, the time of
      // issue, and the claims asked for.
      final held = c.attributes;
      final dt = held['dt'];
      final issuedAt = dt is String ? _issuedAt(dt) : null;
      if (issuedAt == null) {
        throw NotTheCredentialAsked('its time of issue, $dt, is not an '
            'RFC 3339 time with an explicit offset and every field in range, the '
            'form the core writes');
      }
      final apart = issuedAt.difference(DateTime.now()).abs();
      if (apart > _issuedWithin) {
        throw NotTheCredentialAsked('its time of issue, $dt, is '
            '${apart.inMinutes} minutes from this device\'s clock, more than '
            'the ${_issuedWithin.inMinutes} allowed: the core\'s clock and '
            'this device\'s disagree, or it was not dated when asked for');
      }
      for (final name in claims.keys) {
        if (!held.containsKey(name) || !sameContent(held[name], claims[name])) {
          wrong = 'its attribute "$name" is not what was asked for';
          break;
        }
      }
      if (wrong == null) {
        for (final name in held.keys) {
          if (!claims.containsKey(name) &&
              name != 'd' &&
              name != 'i' &&
              name != 'dt') {
            wrong = 'it carries an attribute "$name" that was not asked for';
            break;
          }
        }
      }
    }
    if (wrong != null) throw NotTheCredentialAsked(wrong);
    return c;
  }

  @override
  Future<PresentationResult> presentCredential({
    required String acdcSaid,
    required String holderAid,
    String issuerAid = '',
    String schemaSaid = '',
  }) async {
    await _finishAnyMoveUnderWay();
    final mnemonic = await SecureKeyStore.loadMnemonic();
    if (mnemonic == null) {
      throw Exception('No identity keys found in secure storage.');
    }
    final seed = Bip39.mnemonicToSeed(mnemonic);
    try {
      final state = await _keyInForce(seed);

      // Step 1: Ask the Go backend to build the presentation and compute its SAID.
      final response = await _client.post(
        Uri.parse('$_baseUrl/api/credential/present'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'acdc_said': acdcSaid,
          'holder_aid': holderAid,
          'issuer_aid': issuerAid,
          'schema_said': schemaSaid,
        }),
      );
      if (response.statusCode != 201 && response.statusCode != 200) {
        final body = jsonDecode(response.body);
        throw Exception(
            body['error'] ?? 'Presentation failed: ${response.statusCode}');
      }
      final json = jsonDecode(response.body);
      final presSaidB64 = json['pres_said_b64'] as String? ?? '';
      final presentedB64 = json['presentation_json_b64'] as String? ?? '';

      // What is signed is the identifier of a presentation of the credential
      // asked for, by the holder asked for, and nothing else. The bytes the
      // core sends to be signed are checked against the presentation it sent,
      // and that is read with the core's own parser, which refuses a key event
      // or anything but the one serialisation of a presentation.
      final CheckedPresentation presented;
      try {
        presented = await _km.checkPresentation(base64Decode(presentedB64));
      } on KeyMathRefused catch (e) {
        throw NotThePresentationAsked(
            'the core returned something that is not a presentation: ${e.reason}');
      } on FormatException {
        throw NotThePresentationAsked('the core returned no presentation');
      }
      final String? wrong;
      if (presented.credential != acdcSaid) {
        wrong = 'it presents ${presented.credential}, not $acdcSaid';
      } else if (presented.holder != holderAid) {
        wrong = 'it is by ${presented.holder}, not $holderAid';
      } else if (presented.issuer != issuerAid) {
        wrong = 'it names the issuer "${presented.issuer}", not "$issuerAid"';
      } else if (presented.schema !=
          (schemaSaid.isEmpty ? presented.defaultSchema : schemaSaid)) {
        wrong = 'it is of the schema ${presented.schema}, not $schemaSaid';
      } else if (json['presentation_said'] != presented.said) {
        wrong = 'its identifier is ${presented.said}, not the '
            '${json['presentation_said']} the core said';
      } else if (!_sameBytes(base64Decode(presSaidB64), utf8.encode(presented.said))) {
        wrong = 'the bytes to sign are not its identifier';
      } else {
        wrong = null;
      }
      if (wrong != null) throw NotThePresentationAsked(wrong);

      // Step 2: Sign the presentation's identifier locally with the holder's key
      // in force. This proves possession of the key bound to the holder AID.
      // Private key never leaves this device (ADR-014).
      final child = KeyManager.signingSeed(seed, index: state.generation);
      final key = ed.newKeyFromSeed(child);
      final String cesrSig;
      try {
        final rawSig = ed.sign(key, Uint8List.fromList(utf8.encode(presented.said)));
        cesrSig = await _cesrEncode(base64Encode(rawSig));
      } finally {
        child.fillRange(0, child.length, 0);
        key.bytes.fillRange(0, key.bytes.length, 0);
      }
      return PresentationResult(
        presentationSaid: presented.said,
        presentationJsonB64: presentedB64,
        cesrSignature: cesrSig,
      );
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  static bool _sameBytes(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  @override
  Future<WitnessReceiptResult> submitWitnessReceipt({
    required String eventSaid,
    required String witnessAid,
    required String cesrSignature,
  }) async {
    final response = await _client.post(
      Uri.parse('$_baseUrl/api/receipt/submit'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'event_said': eventSaid,
        'witness_aid': witnessAid,
        'cesr_signature': cesrSignature,
      }),
    );

    if (response.statusCode == 200) {
      final json = jsonDecode(response.body);
      return WitnessReceiptResult(
        accepted: json['accepted'] == true,
        thresholdMet: json['threshold_met'] == true,
        receiptCount: json['receipt_count'] as int? ?? 0,
        errors: List<String>.from(json['errors'] ?? []),
      );
    } else {
      final body = jsonDecode(response.body);
      throw Exception(
          body['error'] ?? 'Receipt submission failed: ${response.statusCode}');
    }
  }

  @override
  Future<KerlEntry> getKERL({
    required String eventSaid,
    int threshold = 0,
  }) async {
    final response = await _client.get(
      Uri.parse(
          '$_baseUrl/api/kerl?event_said=$eventSaid&threshold=$threshold'),
    );

    if (response.statusCode == 200) {
      final json = jsonDecode(response.body);
      return KerlEntry(
        eventSaid: json['event_said'] ?? '',
        receipts: List<Map<String, dynamic>>.from(
          (json['receipts'] as List? ?? [])
              .map((r) => Map<String, dynamic>.from(r)),
        ),
        receiptCount: json['receipt_count'] as int? ?? 0,
        thresholdMet: json['threshold_met'] == true,
      );
    } else {
      throw Exception('Failed to get KERL: ${response.statusCode}');
    }
  }

  @override
  Future<VerificationResult> verifyCredential({
    required String acdcJson,
    String holderAid = '',
    String presentationSaid = '',
    String cesrSignature = '',
    String holderPublicKey = '',
    List<String> trustedSchemaSaids = const [],
  }) async {
    final response = await _client.post(
      Uri.parse('$_baseUrl/api/credential/verify'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'acdc_json': acdcJson,
        'holder_aid': holderAid,
        'presentation_said': presentationSaid,
        'cesr_signature': cesrSignature,
        'holder_public_key': holderPublicKey,
        'trusted_schema_saids': trustedSchemaSaids,
      }),
    );

    if (response.statusCode == 200) {
      final json = jsonDecode(response.body);
      return VerificationResult(
        verified: json['verified'] == true,
        checks: (json['checks'] as Map<String, dynamic>?) ?? {},
        errors: List<String>.from(json['errors'] ?? []),
        acdcSaid: json['acdc_said'] ?? '',
        revocationStatus: json['revocation_status'] as String?,
        revocationReason: json['revocation_reason'] as String?,
      );
    } else {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ??
          'Credential verification failed: ${response.statusCode}');
    }
  }

  @override
  void dispose() {
    _client.close();
  }
}

/// The name this class had when it was only used on desktop.
@Deprecated('Use LocalCoreKeriService — it serves mobile too')
typedef DesktopOnDeviceKeriService = LocalCoreKeriService;

/// A move to a new phrase cannot happen: the old phrase no longer controls
/// the identity, because somebody else holding it moved the identity to keys
/// of their own first. The identity is theirs now; the move is dropped.
class TheOldPhraseNoLongerControlsTheIdentity implements Exception {
  @override
  String toString() => 'somebody else holding the old recovery phrase moved '
      'the identity to keys of their own before this move, so it is no longer '
      'controlled by that phrase and cannot be moved';
}

/// The credential the core returned is not the one this device asked it to
/// build, so no interaction anchoring it is made.
class NotTheCredentialAsked implements Exception {
  NotTheCredentialAsked(this.difference);
  final String difference;
  @override
  String toString() =>
      'the core returned a credential other than the one asked for, so it '
      'is not anchored: $difference';
}

/// The presentation the core returned is not the one this device asked for, so
/// nothing is signed.
class NotThePresentationAsked implements Exception {
  NotThePresentationAsked(this.difference);
  final String difference;
  @override
  String toString() =>
      'the core returned a presentation other than the one asked for, so '
      'nothing is signed: $difference';
}
