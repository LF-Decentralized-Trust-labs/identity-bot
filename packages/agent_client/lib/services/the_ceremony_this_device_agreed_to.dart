import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;

import 'key_math.dart';
import 'signing_a_ceremony_rotation.dart';
import 'the_event_this_device_expects.dart';

/// One owner as the ownership ceremony's terms name them, in the order the
/// rotation lists them.
class CeremonyTermsOwner {
  const CeremonyTermsOwner({
    required this.name,
    required this.aid,
    required this.key,
    required this.next,
    this.existing = false,
    this.carried = false,
    this.signed = false,
    this.binding,
    this.label = '',
    this.rotationSignature = '',
  });

  /// How an owner named now is shown. Empty for an owner brought in: show
  /// the name their binding statement carries, as this device's own Identity
  /// Agent reads it once the statement's signature holds
  /// (`CoreService.checkTheOwnersBroughtIn`), never [label].
  final String name;

  /// For an owner brought in, what the person who started the ceremony typed
  /// for them. Nothing vouches for it, so it is never shown as their name.
  final String label;

  /// The owner identity the rotation names by an owner seal.
  final String aid;

  /// The key listed for this owner: the one they reveal, their key in force
  /// where they are carried forward, or a person brought in's first.
  final String key;

  /// Their pair of next-key digests, classical first.
  final List<String> next;

  /// Named by the organisation's log before this rotation.
  final bool existing;

  /// Carried forward unchanged: listed exactly as the log lists them, taking
  /// no part. Their device does not sign.
  final bool carried;

  /// This owner's device has signed the rotation now waiting.
  final bool signed;

  /// For an owner taking part, their proof that [key] and [next] are
  /// theirs: the statement binding them to this organisation at the event
  /// the change starts from, as they signed it when they accepted
  /// (`statement`), and the signature (`signature`). An owner brought in
  /// signs it as their identity, whose key log comes with it (`kel`); an
  /// owner named now signs it with the key they reveal. This device's own
  /// Identity Agent checks it before it signs; null for an owner carried
  /// forward, who binds nothing.
  final Map<String, dynamic>? binding;

  /// For an owner brought in who has signed the rotation now waiting, their
  /// signature over it. An owner named now signs only once every owner
  /// brought in has; this device's own Identity Agent checks each signature
  /// before it signs. Empty until then.
  final String rotationSignature;

  factory CeremonyTermsOwner.fromJson(Map<String, dynamic> j) =>
      CeremonyTermsOwner(
        name: '${j['name'] ?? ''}',
        label: '${j['label'] ?? ''}',
        aid: '${j['aid'] ?? ''}',
        key: '${j['key'] ?? ''}',
        next: [for (final d in (j['next'] as List? ?? const [])) '$d'],
        existing: j['existing'] == true,
        carried: j['carried'] == true,
        signed: j['signed'] == true,
        binding: j['binding'] is Map
            ? Map<String, dynamic>.from(j['binding'] as Map)
            : null,
        rotationSignature: '${j['rotation_signature'] ?? ''}',
      );

  CeremonyOwner get asOwner => CeremonyOwner(
      aid: aid, key: key, next: next, existing: existing, carried: carried);
}

/// A waiting machine taking the place of an organisation's machine that was
/// lost with no backup, as the owners' ceremony on that machine names it: the
/// organisation, and the machine's offer of its key with the attestation each
/// owner's device checks.
class CeremonyReplacement {
  const CeremonyReplacement(
      {required this.organisation,
      required this.offer,
      this.claimer = '',
      this.asGiven = const {}});

  /// The organisation whose machine is replaced.
  final String organisation;

  /// The owner identity that asked for the replacement, whose signed request
  /// names the waiting machine's key. Shown to the person, and kept in what
  /// they agree to, so every owner who signs knows whose request it is.
  final String claimer;

  /// The waiting machine's offer, as it made it.
  final Map<String, dynamic> offer;

  /// The replacement exactly as the organisation gave it, the owner's signed
  /// request for it included. It is passed to this device's own Identity
  /// Agent, which signs for the waiting machine's key only where an owner the
  /// organisation's log names asked for that key.
  final Map<String, dynamic> asGiven;

  factory CeremonyReplacement.fromJson(Map<String, dynamic> j) =>
      CeremonyReplacement(
        organisation: '${j['organisation'] ?? ''}',
        offer: Map<String, dynamic>.from(j['offer'] as Map? ?? const {}),
        claimer: '${j['claimer'] ?? ''}',
        asGiven: j,
      );
}

/// What an ownership ceremony says it is about to do, as the organisation's
/// Identity Agent tells an owner's device: who the owners will be, how many
/// must act in the next rotation, whether the machine's key is being dropped
/// (a hand-over), who is removed, and the rotation waiting.
class CeremonyTerms {
  const CeremonyTerms({
    required this.stage,
    required this.handOver,
    required this.threshold,
    required this.aid,
    required this.sn,
    required this.prior,
    required this.digest,
    this.from = '',
    required this.machineKey,
    this.newMachineKey = false,
    this.machineOffer,
    this.replacement,
    this.restoreOpening,
    this.machineProposal = '',
    required this.removed,
    required this.toad,
    required this.cuts,
    required this.adds,
    required this.anchors,
    required this.owners,
  });

  final CeremonyStage stage;
  final bool handOver;
  final int threshold;
  final String aid;
  final int sn;
  final String prior;
  final String digest;

  /// The digest of the organisation's establishment event this change
  /// starts from: the one every owner brought in bound their keys to.
  final String from;

  /// The machine's key, which goes on signing the organisation's daily work;
  /// empty in a hand-over.
  final String machineKey;

  /// Whether [machineKey] is a new key for the machine, its routine change
  /// of key, which the owners name and that key signs.
  final bool newMachineKey;

  /// The machine's attestation of [machineKey] where the rotation names a new
  /// one: its key, its backup signing key, and sealed hardware vouching for
  /// both. Null where the rotation keeps the machine's key. It is passed to
  /// this device's own Identity Agent exactly as the organisation gave it,
  /// which checks it and signs a new machine key only with it.
  final Map<String, dynamic>? machineOffer;

  /// Set where the rotation names a waiting machine's key in place of a
  /// machine lost with no backup: the owners' ceremony runs on the waiting
  /// machine, not on the organisation's own.
  final CeremonyReplacement? replacement;

  /// Set where a restore of the organisation opened this ceremony: the
  /// approving owner's opening, which names the restore, the new machine key
  /// and its attestation, signed by that owner. It is passed to this
  /// device's own Identity Agent exactly as the organisation gave it, which
  /// signs the rotation only where its new machine key is the one the
  /// opening names, signed by an owner the organisation's log names.
  final Map<String, dynamic>? restoreOpening;

  /// Set in a routine change of the machine's key: the machine in force's
  /// signed proposal of its next key, passed to this device's own Identity
  /// Agent as given. That Identity Agent signs a new machine key only as the
  /// machine in force, an approving owner's opening of a restore, or an
  /// owner's request for a replacement proposed it.
  final String machineProposal;

  /// The owner who approved the restore that opened this ceremony, as the
  /// opening names them, or '' where no restore opened it. What the person
  /// is shown; their own Identity Agent checks the signature.
  String get restoreApprovedBy {
    final text = restoreOpening?['text'];
    if (text is! String) return '';
    try {
      final fields = jsonDecode(text);
      return fields is Map ? '${fields['owner_aid'] ?? ''}' : '';
    } on FormatException {
      return '';
    }
  }

  /// Whether the rotation names a key for the organisation's machine other
  /// than the one in force: its routine change of key, or a replacement.
  bool get namesANewMachineKey => newMachineKey || replacement != null;

  /// The owners named now whom this change leaves out.
  final List<String> removed;
  final int toad;
  final List<String> cuts;
  final List<String> adds;
  final List<Object?> anchors;
  final List<CeremonyTermsOwner> owners;

  factory CeremonyTerms.fromJson(Map<String, dynamic> j) {
    final stage = '${j['stage']}';
    return CeremonyTerms(
      stage: CeremonyStage.values.firstWhere((s) => s.wire == stage,
          orElse: () => throw FormatException('an unknown rotation "$stage"')),
      handOver: j['hand_over'] == true,
      threshold: (j['threshold'] as num).toInt(),
      aid: '${j['aid']}',
      sn: int.parse('${j['sn']}', radix: 16),
      prior: '${j['prior']}',
      digest: '${j['d']}',
      from: '${j['from'] ?? ''}',
      machineKey: '${j['machine_key'] ?? ''}',
      newMachineKey: j['new_machine_key'] == true,
      machineOffer: j['machine_offer'] is Map
          ? Map<String, dynamic>.from(j['machine_offer'] as Map)
          : null,
      restoreOpening: j['restore_opening'] is Map
          ? Map<String, dynamic>.from(j['restore_opening'] as Map)
          : null,
      machineProposal: '${j['machine_proposal'] ?? ''}',
      replacement: j['replacement'] is Map
          ? CeremonyReplacement.fromJson(
              Map<String, dynamic>.from(j['replacement'] as Map))
          : null,
      removed: [for (final r in (j['removed'] as List? ?? const [])) '$r'],
      toad: int.tryParse('${j['toad'] ?? '0'}', radix: 16) ?? 0,
      cuts: [for (final c in (j['cuts'] as List? ?? const [])) '$c'],
      adds: [for (final c in (j['adds'] as List? ?? const [])) '$c'],
      anchors: List<Object?>.from(j['anchors'] as List? ?? const []),
      owners: [
        for (final o in (j['owners'] as List? ?? const []))
          CeremonyTermsOwner.fromJson(Map<String, dynamic>.from(o as Map))
      ],
    );
  }

  /// The owners this change brings in, each with the proof their terms gave
  /// and the comparison code the person confirmed for them in [confirmed]
  /// (by owner identity), as this device's own Identity Agent is told them:
  /// the owners the person agreed to add, and nobody else
  /// (`CoreService.signACeremonyRotation`).
  List<Map<String, dynamic>> added(
          [Map<String, String> confirmed = const {}]) =>
      [
        for (final o in owners)
          if (!o.existing)
            {
              ...?o.binding,
              'aid': o.aid,
              'compared_code': confirmed[o.aid] ?? '',
              'rotation_signature': o.rotationSignature,
            }
      ];

  /// The other owners named now who take part, each with the statement they
  /// signed with the key they reveal, as this device's own Identity Agent is
  /// told them: it signs no rotation that reveals an owner's key with a key
  /// or pair their statement does not name (`CoreService.signACeremonyRotation`).
  List<Map<String, dynamic>> revealed(String me) => [
        for (final o in owners)
          if (o.existing && !o.carried && o.aid != me && o.binding != null)
            {...?o.binding, 'aid': o.aid}
      ];

  /// How many owners' devices have signed the rotation waiting.
  int get signedCount => owners.where((o) => o.signed).length;

  /// The rotation this device is to expect, for [me], its owner identity.
  ExpectedEvent expectedFor(String me) => ExpectedEvent.asAnOwnerInACeremony(
        handOver: handOver,
        aid: aid,
        sn: sn,
        prior: prior,
        machineKey: machineKey,
        owners: [for (final o in owners) o.asOwner],
        me: me,
        threshold: threshold,
        anchors: anchors,
        toad: toad,
        cuts: cuts,
        adds: adds,
      );
}

/// What the person agreed to when they were shown the rotation and said to
/// sign it: the owners and their keys, the threshold, who is removed, the
/// machine's key, and where the rotation goes. Offered again under the same
/// invitation, the terms must be these, so an organisation cannot change who
/// the owners are behind the person's back.
class CeremonyAgreement {
  const CeremonyAgreement(this._j);
  final Map<String, dynamic> _j;

  /// [confirmed] is, by owner identity, the comparison code the person
  /// confirmed for each owner brought in.
  factory CeremonyAgreement.of(CeremonyTerms t,
          [Map<String, String> confirmed = const {}]) =>
      CeremonyAgreement({
        'aid': t.aid,
        'hand_over': t.handOver,
        'threshold': t.threshold,
        'machine_key': t.machineKey,
        'new_machine_key': t.newMachineKey,
        // The organisation whose lost machine a waiting one replaces, or ''.
        'replacement': t.replacement?.organisation ?? '',
        // The owner who asked for that replacement, or ''.
        'replacement_claimer': t.replacement?.claimer ?? '',
        'removed': [...t.removed]..sort(),
        // The owners the change brings in: exactly these, and nobody else.
        'added': [
          for (final o in t.owners)
            if (!o.existing) o.aid
        ]..sort(),
        // The comparison code confirmed for each of them.
        'confirmed': {
          for (final o in t.owners)
            if (!o.existing) o.aid: confirmed[o.aid] ?? ''
        },
        // Where the rotation sits.
        'd': t.digest,
        'sn': t.sn,
        'toad': t.toad,
        'owners': {
          for (final o in t.owners)
            o.aid: {
              'key': o.key,
              'next': o.next,
              'existing': o.existing,
              'carried': o.carried,
            }
        },
      });

  factory CeremonyAgreement.fromJson(String s) =>
      CeremonyAgreement(Map<String, dynamic>.from(jsonDecode(s) as Map));
  String toJson() => jsonEncode(_j);

  /// What differs between this and [t], in words, or null when nothing does.
  /// Only the people, their keys and the terms: whether a different rotation
  /// may be signed at all is for this device's own Identity Agent, which signs
  /// one rotation from each establishment event of the organisation's log.
  String? differenceFrom(CeremonyTerms t,
      [Map<String, String> confirmed = const {}]) {
    final now = CeremonyAgreement.of(t, confirmed)._j;
    for (final k in ['aid', 'hand_over', 'threshold', 'machine_key', 'toad']) {
      if ('${_j[k]}' != '${now[k]}') return 'the $k of the ceremony changed';
    }
    if ((_j['new_machine_key'] == true) != (now['new_machine_key'] == true)) {
      return 'whether the machine gets a new key is not what you agreed to';
    }
    if ('${_j['replacement'] ?? ''}' != '${now['replacement']}') {
      return 'whether a waiting machine replaces a lost one is not what you agreed to';
    }
    if ('${_j['replacement_claimer'] ?? ''}' !=
        '${now['replacement_claimer']}') {
      return 'the owner who asked for the replacement is not the one you agreed to';
    }
    if (jsonEncode(_j['removed']) != jsonEncode(now['removed'])) {
      return 'who the change removes is not what you agreed to';
    }
    if (jsonEncode(_j['added']) != jsonEncode(now['added'])) {
      return 'who the change brings in is not what you agreed to';
    }
    if (jsonEncode(_sorted(_j['confirmed'] ?? const {})) !=
        jsonEncode(_sorted(now['confirmed']))) {
      return 'the comparison codes of the owners brought in are not the ones you confirmed';
    }
    if (jsonEncode(_sorted(_j['owners'])) !=
        jsonEncode(_sorted(now['owners']))) {
      return 'the owners, or their keys, are not the ones you agreed to';
    }
    return null;
  }

  static Object? _sorted(Object? v) => v is Map
      ? {for (final k in (v.keys.toList()..sort())) '$k': _sorted(v[k])}
      : v is List
          ? [for (final e in v) _sorted(e)]
          : v;
}

/// Where this device keeps what the person agreed to, so a rotation offered
/// again is held to it.
abstract class CeremonyAgreements {
  Future<CeremonyAgreement?> read(String token);
  Future<void> write(String token, CeremonyAgreement agreement);
}

class InMemoryCeremonyAgreements implements CeremonyAgreements {
  final Map<String, CeremonyAgreement> _m = {};
  @override
  Future<CeremonyAgreement?> read(String token) async => _m[token];
  @override
  Future<void> write(String token, CeremonyAgreement agreement) async =>
      _m[token] = agreement;
}

/// [CeremonyAgreements] in the device's secure storage, under a digest of the
/// invitation code (the code itself is a secret and is not a storage name).
class SecureCeremonyAgreements implements CeremonyAgreements {
  SecureCeremonyAgreements({FlutterSecureStorage? storage})
      : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(encryptedSharedPreferences: true),
              mOptions: MacOsOptions(useDataProtectionKeyChain: false),
            );
  final FlutterSecureStorage _storage;

  String _name(String token) =>
      'ceremony_agreement_${crypto.sha256.convert(utf8.encode(token)).toString().substring(0, 32)}';

  @override
  Future<CeremonyAgreement?> read(String token) async {
    final raw = await _storage.read(key: _name(token));
    return raw == null || raw.isEmpty ? null : CeremonyAgreement.fromJson(raw);
  }

  @override
  Future<void> write(String token, CeremonyAgreement agreement) =>
      _storage.write(key: _name(token), value: agreement.toJson());
}

/// The [CeremonyNotSigned.refusalCode] of a refusal where this device
/// already signed a different rotation from the same establishment event of
/// the organisation's key history. Its person may confirm that the earlier
/// rotation was never finished and is abandoned, and ask again with
/// `abandonEarlier`; this device's own Identity Agent decides whether that is
/// allowed yet.
const anotherRotationSignedFromThisEvent =
    'another_rotation_signed_from_this_event';

/// The [CeremonyNotSigned.refusalCode] of a refusal where the rotation
/// reveals the key of another owner named now with a key or pair that owner
/// did not bind with the key they reveal, or with no statement from them.
const anOwnerWhoRevealsAKeyDidNotBindTheirPair =
    'an_owner_who_reveals_a_key_did_not_bind_their_pair';

/// The [CeremonyNotSigned.refusalCode] of a refusal where the rotation names
/// a new key for the organisation's machine that the approving owner's
/// opening of the restore does not name, or the opening is not that owner's,
/// or has expired.
const notTheApproversOpening = 'not_the_approvers_opening';

/// The [CeremonyNotSigned.refusalCode] of a refusal where the rotation names
/// a new key for the organisation's machine and the terms carry no proposal
/// of it by anybody with standing: not the machine key in force, not the
/// approving owner's opening of a restore, and not an owner's request for a
/// replacement.
const machineKeyNotProposed = 'machine_key_not_proposed';

/// This device, or the Identity Agent it belongs to, would not sign. The
/// reason is that Identity Agent's own words where it refused: it is the one
/// place the rules a rotation keeps are checked, and its words are shown as
/// they are.
class CeremonyNotSigned implements Exception {
  CeremonyNotSigned(this.reason, {this.refusalCode = ''});
  final String reason;

  /// What kind of refusal it is, where the Identity Agent said
  /// ([anotherRotationSignedFromThisEvent],
  /// [anOwnerWhoRevealsAKeyDidNotBindTheirPair], [notTheApproversOpening],
  /// [machineKeyNotProposed], or `update_needed` where the machine is of an
  /// earlier version), else empty.
  final String refusalCode;

  /// Whether the person may be offered to abandon the rotation this device
  /// signed earlier from the same establishment event.
  bool get mayAbandonTheEarlier =>
      refusalCode == anotherRotationSignedFromThisEvent;

  @override
  String toString() => reason;
}

/// What an ownership ceremony is doing, as an invited owner's device reads it.
class CeremonyReading {
  const CeremonyReading(this.status, this.terms, {this.detail = ''});

  /// Why it failed, in the organisation's words, when it did.
  final String detail;

  /// collecting (others have still to accept), signing, applied, failed or
  /// abandoned.
  final String status;

  /// The rotation waiting and who it is for; only while [status] is signing.
  final CeremonyTerms? terms;
}

/// An owner's side of an ownership ceremony: reading what it is to agree to,
/// and signing the rotation only when it is exactly that.
///
/// The organisation's Identity Agent is reached at [orgUrl], the address the invitation
/// was redeemed at; the key that signs is this device's own Identity Agent's, asked
/// through [signWithDeviceKey], so the key never leaves it.
class CeremonyDevice {
  CeremonyDevice({
    required this.client,
    required this.signWithDeviceKey,
    required this.km,
    CeremonyAgreements? agreements,
  }) : agreements = agreements ?? SecureCeremonyAgreements();

  /// Reaches the organisation's Identity Agent.
  final http.Client client;

  /// Asks this device's own Identity Agent for the signature its owner key
  /// owes, with what the person agreed to: how many owners must act next, who
  /// the change removes, who it brings in with each one's proof of their keys
  /// and the comparison code the person confirmed ([CeremonyTerms.added]),
  /// the statement of each other owner named now who takes part
  /// ([CeremonyTerms.revealed]), where the rotation names a new key for the organisation's machine, the
  /// machine's attestation of it ([CeremonyTerms.machineOffer]), where a
  /// restore opened the ceremony, the approving owner's opening
  /// ([CeremonyTerms.restoreOpening]), the machine in force's proposal of
  /// its next key ([CeremonyTerms.machineProposal]), the replacement as given
  /// ([CeremonyReplacement.asGiven]), and whether
  /// the person confirmed that a rotation this device signed earlier from the
  /// same establishment event is abandoned ([abandonEarlier])
  /// (`CoreService.signACeremonyRotation`). That Identity Agent is the one
  /// place the rules are checked: it reads the organisation's log, checks the
  /// rotation and every proof and code against it, and says where its
  /// signature goes, or throws [CeremonyNotSigned] with why.
  final Future<DeviceSignature> Function(String token,
      {required List<int> raw,
      required int threshold,
      required List<String> removed,
      required List<Map<String, dynamic>> added,
      required List<Map<String, dynamic>> revealed,
      required Map<String, dynamic>? machineOffer,
      required Map<String, dynamic>? restoreOpening,
      required String machineProposal,
      required Map<String, dynamic>? replacement,
      required bool abandonEarlier}) signWithDeviceKey;
  final KeyMath km;
  final CeremonyAgreements agreements;

  /// Where the ceremony has got to, and, once everyone has accepted and there
  /// is a rotation to sign, what it is about. Null when the organisation knows
  /// no ceremony for this code.
  Future<CeremonyReading?> read(String orgUrl, String token) async {
    final res = await client.get(Uri.parse(
        '$orgUrl/api/signer/invites/${Uri.encodeComponent(token)}/ceremony-terms'));
    if (res.statusCode == 404) return null;
    if (res.statusCode != 200) {
      throw CeremonyNotSigned(
          'the organisation could not say what is to be signed (${res.statusCode})');
    }
    final j = Map<String, dynamic>.from(jsonDecode(res.body) as Map);
    final status = '${j['status'] ?? ''}';
    return CeremonyReading(
        status, status == 'signing' ? CeremonyTerms.fromJson(j) : null,
        detail: '${j['detail'] ?? ''}');
  }

  /// Signs the rotation in [terms], having the person's agreement to it, as
  /// [me], the owner identity this device accepted the invitation as.
  /// [confirmedCodes] is, by owner identity, the comparison code the person
  /// confirmed for each owner brought in: the code this device's own Identity
  /// Agent worked out (`CoreService.checkTheOwnersBroughtIn`), which matched
  /// the one that owner's own phone showed. That Identity Agent signs an
  /// owner in only with it.
  ///
  /// What the person agreed to is recorded; offered again under the same
  /// invitation, the terms must be the same, unless [abandonEarlier]: the
  /// person confirmed, having been told so
  /// ([CeremonyNotSigned.mayAbandonTheEarlier]), that the rotation this
  /// device signed earlier was never finished and is abandoned, and agreed to
  /// these terms in its place.
  Future<CeremonySigned> sign(String orgUrl, String token, CeremonyTerms terms,
      {required String me,
      Map<String, String> confirmedCodes = const {},
      bool abandonEarlier = false}) async {
    final mine = terms.owners.where((o) => o.aid == me);
    if (mine.isEmpty) {
      throw CeremonyNotSigned('this device is not one of the owners named');
    }
    if (mine.first.carried) {
      throw CeremonyNotSigned(
          'this change carries you forward unchanged, so this device takes no part and signs nothing');
    }
    // Whether the rotation keeps the rules (its shape, the owners brought in
    // and their proofs and codes, the machine's key and its attestation, the
    // place in the organisation's log) is for this device's own Identity
    // Agent, which refuses with why. This checks only that the rotation
    // offered is the one these terms describe, as the person saw them.
    final ExpectedEvent expected;
    try {
      expected = terms.expectedFor(me);
    } on ArgumentError catch (e) {
      throw CeremonyNotSigned('${e.message}');
    }
    final agreed = abandonEarlier ? null : await agreements.read(token);
    final why = agreed?.differenceFrom(terms, confirmedCodes);
    if (why != null) throw CeremonyNotSigned(why);
    await agreements.write(token, CeremonyAgreement.of(terms, confirmedCodes));
    return signTheCeremonyRotation(
      client,
      orgUrl,
      token: token,
      stage: terms.stage,
      sign: (raw) => signWithDeviceKey(token,
          raw: raw,
          threshold: terms.threshold,
          removed: terms.removed,
          added: terms.added(confirmedCodes),
          revealed: terms.revealed(me),
          machineOffer: terms.machineOffer,
          restoreOpening: terms.restoreOpening,
          machineProposal: terms.machineProposal,
          replacement: terms.replacement?.asGiven,
          abandonEarlier: abandonEarlier),
      km: km,
      expected: expected,
    );
  }
}
