import 'dart:convert';
import 'package:http/http.dart' as http;
import 'root_seed_handoff.dart';
import 'the_agent_this_app_talks_to.dart';

class PairwiseCheck {
  final int contactIndex;
  final String? contactAid;
  final String pairwiseAid;
  final bool matched;

  PairwiseCheck({
    required this.contactIndex,
    this.contactAid,
    required this.pairwiseAid,
    required this.matched,
  });

  factory PairwiseCheck.fromJson(Map<String, dynamic> json) {
    return PairwiseCheck(
      contactIndex: json['contact_index'] ?? 0,
      contactAid: json['contact_aid'],
      pairwiseAid: json['pairwise_aid'] ?? '',
      matched: json['matched'] ?? false,
    );
  }
}

/// A contact whose pairwise identity a restore could not check, and why.
/// Never counted among the checks.
class PairwiseNotChecked {
  final String contactAid;
  final String reason;

  PairwiseNotChecked({required this.contactAid, required this.reason});

  factory PairwiseNotChecked.fromJson(Map<String, dynamic> json) {
    return PairwiseNotChecked(
      contactAid: json['contact_aid'] ?? '',
      reason: json['reason'] ?? '',
    );
  }

  static List<PairwiseNotChecked> listFrom(dynamic raw) =>
      (raw as List<dynamic>? ?? [])
          .map((e) => PairwiseNotChecked.fromJson(e as Map<String, dynamic>))
          .toList();
}

/// What a restore waits on: before anything is written, enough of the
/// identity's witnesses answering to show its current key history
/// (`for` = "history"); after its rotation, the witnesses holding that
/// rotation with receipts (`for` = "receipts").
class RecoveryWaitingForWitnesses implements Exception {
  final String waitingFor;
  final String reason;

  /// How many witnesses the identity's log names, how many answered holding
  /// it, and how many must.
  final int named;
  final int answered;
  final int needed;

  /// Witnesses no address is known for (not found), and those found and not
  /// reached.
  final List<String> unlocated;
  final List<String> unreached;

  /// Whether a witness shows another event of the identity where its recovery
  /// rotation goes. An abandon then answers why it is refused.
  final bool anotherHistory;

  RecoveryWaitingForWitnesses({
    required this.waitingFor,
    required this.reason,
    this.named = 0,
    this.answered = 0,
    this.needed = 0,
    this.unlocated = const [],
    this.unreached = const [],
    this.anotherHistory = false,
  });

  factory RecoveryWaitingForWitnesses.fromJson(Map<String, dynamic> json) =>
      RecoveryWaitingForWitnesses(
        waitingFor: (json['for'] ?? '').toString(),
        reason: (json['reason'] ?? '').toString(),
        named: json['named'] ?? 0,
        answered: json['answered'] ?? 0,
        needed: json['needed'] ?? 0,
        unlocated: _strings(json['unlocated']),
        unreached: _strings(json['unreached']),
        anotherHistory: json['another_history'] == true,
      );

  @override
  String toString() => reason;
}

/// A restore refused because the identity's key log is duplicitous: two
/// different validly signed events at one place, or a key its seed does not
/// make. The events are as published; [heldEvent] is empty for the second kind.
class RecoveryRefusedForDuplicity implements Exception {
  final int at;
  final String heldEvent;
  final String rivalEvent;
  final String why;

  RecoveryRefusedForDuplicity(
      {required this.at,
      this.heldEvent = '',
      required this.rivalEvent,
      required this.why});

  factory RecoveryRefusedForDuplicity.fromJson(Map<String, dynamic> json) =>
      RecoveryRefusedForDuplicity(
        at: json['at'] ?? 0,
        heldEvent: (json['held_event'] ?? '').toString(),
        rivalEvent: (json['rival_event'] ?? '').toString(),
        why: (json['why'] ?? '').toString(),
      );

  @override
  String toString() => why;
}

/// A restore refused for good: the identity's witnesses cannot be found in
/// enough number ever to answer here. [RecoveryService.abandon] removes what it
/// wrote, unless its recovery rotation is made.
class RecoveryCannotFinish implements Exception {
  final RecoveryWaitingForWitnesses why;
  RecoveryCannotFinish(this.why);
  @override
  String toString() => why.reason;
}

/// A restore of an organisation whose owners name its keys, refused because
/// the owners named cannot sign its recovery rotation as asked. The owners
/// alone change an organisation's keys: a restore's recovery rotation is
/// signed by the approving owner where they meet the owners' threshold
/// alone, and otherwise made by the owners' ceremony the approving owner
/// opens. [code] says which refusal it is:
///  - [notAnOwner]: the request comes from an identity the organisation's
///    log does not name as an owner;
///  - [otherOwnersMustSign]: the approver is not an owner the organisation's
///    log names, so it neither signs the rotation nor opens a ceremony;
///  - [ownerKeyNotCommitted]: an owner's approval names a key, or a new pair,
///    the organisation's log did not commit to.
class RecoveryRefusedTheOwnersMustSign implements Exception {
  static const notAnOwner = 'not_an_owner';
  static const otherOwnersMustSign = 'other_owners_must_sign';
  static const ownerKeyNotCommitted = 'owner_key_not_committed';
  static const codes = {notAnOwner, otherOwnersMustSign, ownerKeyNotCommitted};

  final String code;
  final String reason;
  RecoveryRefusedTheOwnersMustSign(this.code, this.reason);
  @override
  String toString() => reason;
}

/// A restore by a recovery phrase refused because the identity is restored
/// only by its owners' approval: a machine answers this to verify, start and
/// activate before it opens anything, and a person's device answers it for an
/// archive of a machine or of an identity whose key log names owners. The
/// restore is made from an owner's device instead.
class RecoveryRefusedTheOwnersApproveThisRestore implements Exception {
  static const code = 'the_owners_approve_this_restore';

  final String reason;
  RecoveryRefusedTheOwnersApproveThisRestore(this.reason);

  /// Throws it where [resp] is that refusal.
  static void throwIfRefused(http.Response resp) {
    try {
      final body = jsonDecode(resp.body);
      if (body is Map && body['code'] == code) {
        throw RecoveryRefusedTheOwnersApproveThisRestore(
            '${body['details'] ?? body['error'] ?? code}');
      }
    } on FormatException {
      return;
    }
  }

  @override
  String toString() => reason;
}

/// A restore refused for what the archive is, whatever words, shares or
/// passphrase are given with it: verify, start and activate each answer it.
/// Every archive is signed by its identity, and a restore takes no archive
/// without that signature. [code] is the core's own code for the refusal, so
/// a screen keys on it and does not ask for the words again:
///  - [notAnArchive]: the file is not a backup at all;
///  - [archiveDamaged]: the file ends inside its header, or its header
///    cannot be read;
///  - [newerThanThisSoftware]: the archive is in a newer format;
///  - [headerNotCanonical]: the header is not in its one form;
///  - [archiveNotSigned]: the archive is without its identity's signature,
///    because it was made before archives were signed or somebody else made
///    it;
///  - [ciphertextMismatch]: the body was cut short or changed;
///  - [contentKeyMismatch]: the header does not commit to the content key;
///  - [notThisIdentity]: the archive's own key log is not the log of the
///    identity its header names;
///  - [archiveNotInLog]: the header's place is not in its identity's key log;
///  - [identitySignatureInvalid]: the signature does not check;
///  - [notTheMachinesKey]: the signature is by a key of the identity other
///    than the writing Identity Agent's own.
class RecoveryRefusedTheArchive implements Exception {
  static const notAnArchive = 'not_an_archive';
  static const archiveDamaged = 'archive_damaged';
  static const newerThanThisSoftware = 'archive_newer_than_this_software';
  static const headerNotCanonical = 'header_not_canonical';
  static const archiveNotSigned = 'archive_not_signed';
  static const ciphertextMismatch = 'ciphertext_mismatch';
  static const contentKeyMismatch = 'content_key_mismatch';
  static const notThisIdentity = 'not_this_identity';
  static const archiveNotInLog = 'archive_not_in_log';
  static const identitySignatureInvalid = 'identity_signature_invalid';
  static const notTheMachinesKey = 'not_the_machines_key';
  static const codes = {
    notAnArchive,
    archiveDamaged,
    newerThanThisSoftware,
    headerNotCanonical,
    archiveNotSigned,
    ciphertextMismatch,
    contentKeyMismatch,
    notThisIdentity,
    archiveNotInLog,
    identitySignatureInvalid,
    notTheMachinesKey,
  };

  final String code;
  final String reason;
  RecoveryRefusedTheArchive(this.code, this.reason);

  /// Throws it where [resp] is one of these refusals.
  static void throwIfRefused(http.Response resp) {
    try {
      final body = jsonDecode(resp.body);
      if (body is Map && codes.contains(body['code'])) {
        final code = body['code'] as String;
        throw RecoveryRefusedTheArchive(
            code, '${body['details'] ?? body['error'] ?? code}');
      }
    } on FormatException {
      return;
    }
  }

  @override
  String toString() => reason;
}

/// An owner of the organisation a restore's ceremony is for, with the
/// invitation the approving owner's device hands them: each owner accepts it
/// on their own device and signs the restore's rotation there.
class RestoreInvitation {
  final String ownerAid;
  final String name;
  final String inviteUrl;
  const RestoreInvitation(
      {required this.ownerAid, required this.name, required this.inviteUrl});

  factory RestoreInvitation.fromJson(Map<String, dynamic> json) =>
      RestoreInvitation(
        ownerAid: (json['owner_aid'] ?? '').toString(),
        name: (json['name'] ?? '').toString(),
        inviteUrl: (json['invite_url'] ?? '').toString(),
      );
}

/// What became of a restore this device approved, as the restored machine
/// answered it and this device's own Identity Agent checked it.
class RestoreOutcome {
  /// The restore's state: awaiting_owners, restoring, passed, live, refused
  /// or expired.
  final String state;

  /// Why it was refused or expired, else empty.
  final String code;

  /// The owners' ceremony this device opened for the restore's rotation,
  /// where the approving owner does not meet the owners' threshold alone,
  /// else empty; and each owner's invitation into it, to hand to them.
  final String ceremonyId;
  final List<RestoreInvitation> invitations;

  /// What the restore still waits for, in this device's words, else empty.
  final String waiting;

  /// The kind of refusal of this device's signature, where it said:
  /// `another_rotation_signed_from_this_event` offers its person to abandon
  /// the earlier rotation.
  final String refusalCode;

  const RestoreOutcome({
    required this.state,
    this.code = '',
    this.ceremonyId = '',
    this.invitations = const [],
    this.waiting = '',
    this.refusalCode = '',
  });

  factory RestoreOutcome.fromJson(Map<String, dynamic> json) => RestoreOutcome(
        state: (json['state'] ?? '').toString(),
        code: (json['code'] ?? '').toString(),
        ceremonyId: (json['ceremony_id'] ?? '').toString(),
        invitations: [
          for (final i in (json['invitations'] as List? ?? const []))
            if (i is Map)
              RestoreInvitation.fromJson(Map<String, dynamic>.from(i))
        ],
        waiting: (json['waiting'] ?? '').toString(),
        refusalCode: (json['refusal_code'] ?? '').toString(),
      );
}

/// A recovery rotation this machine made and signed, held for the
/// organisation's owner to sign from their own device: a restore by an
/// owner's approval of an organisation whose owners name its keys goes live
/// only once the owner's device has checked that rotation and signed it.
class RecoveryAwaitingOwners {
  /// The rotation's bytes, in standard base64, and its digest.
  final String eventB64;
  final String digest;
  const RecoveryAwaitingOwners({required this.eventB64, required this.digest});

  factory RecoveryAwaitingOwners.fromJson(Map<String, dynamic> json) =>
      RecoveryAwaitingOwners(
        eventB64: (json['event_b64'] ?? '').toString(),
        digest: (json['d'] ?? '').toString(),
      );
}

/// A restore refused because the identity's ownership changed after the
/// backup was made: its key log names owners again at [at]. A newer backup is
/// what restores it.
class RecoveryRefusedOwnershipChanged implements Exception {
  final int at;
  final String digest;
  RecoveryRefusedOwnershipChanged({required this.at, required this.digest});
  @override
  String toString() => 'ownership changed after this backup, at event $at';
}

/// An anchor of an event installed from the witnesses that no restored record
/// matches: made after the backup and not on this device.
class AdoptedAnchor {
  final int sn;
  final String event;
  final String kind;
  final String names;
  AdoptedAnchor(
      {required this.sn,
      required this.event,
      required this.kind,
      this.names = ''});
  factory AdoptedAnchor.fromJson(Map<String, dynamic> json) => AdoptedAnchor(
        sn: json['sn'] ?? 0,
        event: (json['event'] ?? '').toString(),
        kind: (json['kind'] ?? '').toString(),
        names: (json['names'] ?? '').toString(),
      );
}

/// What the identity's witnesses held beyond the backup, installed as its key
/// history: its data is from the backup's date, its key history is current.
class WitnessedBeyondBackup {
  final int events;
  final int establishment;
  final int interactions;
  final int witnessedTip;

  /// Anchors of those events that are not on this device.
  final List<AdoptedAnchor> notOnThisDevice;

  WitnessedBeyondBackup(
      {required this.events,
      this.establishment = 0,
      this.interactions = 0,
      this.witnessedTip = 0,
      this.notOnThisDevice = const []});

  factory WitnessedBeyondBackup.fromJson(Map<String, dynamic> json) =>
      WitnessedBeyondBackup(
        events: json['events'] ?? 0,
        establishment: json['establishment'] ?? 0,
        interactions: json['interactions'] ?? 0,
        witnessedTip: json['witnessed_tip'] ?? 0,
        notOnThisDevice: (json['not_on_this_device'] as List<dynamic>? ?? [])
            .map((e) => AdoptedAnchor.fromJson(e as Map<String, dynamic>))
            .toList(),
      );
}

List<String> _strings(dynamic raw) =>
    (raw as List<dynamic>? ?? []).map((e) => e.toString()).toList();

class RecoveryVerifyResult {
  final bool valid;
  final String? identityAid;
  final int sectionCount;
  final List<PairwiseCheck> pairwiseChecks;
  final List<PairwiseNotChecked> pairwiseUnchecked;

  /// Contacts whose pairwise identity the archive's seed makes differently.
  /// They do not stop the restore.
  final List<PairwiseNotChecked> pairwiseNotReproduced;

  /// When the archive says it was made, read from inside it once it has been
  /// proved authentic. The name it was stored under is not to be believed;
  /// this is.
  final String archiveCreatedAt;

  /// Things to tell the person before they go on: an archive that is older
  /// than one this device has seen, or named as newer than it is.
  final List<String> warnings;

  RecoveryVerifyResult({
    required this.valid,
    this.identityAid,
    required this.sectionCount,
    required this.pairwiseChecks,
    this.pairwiseUnchecked = const [],
    this.pairwiseNotReproduced = const [],
    this.archiveCreatedAt = '',
    this.warnings = const [],
  });

  factory RecoveryVerifyResult.fromJson(Map<String, dynamic> json) {
    return RecoveryVerifyResult(
      valid: json['valid'] ?? false,
      identityAid: json['identity_aid'],
      sectionCount: json['section_count'] ?? 0,
      pairwiseChecks: (json['pairwise_checks'] as List<dynamic>? ?? [])
          .map((e) => PairwiseCheck.fromJson(e as Map<String, dynamic>))
          .toList(),
      pairwiseUnchecked:
          PairwiseNotChecked.listFrom(json['pairwise_unchecked']),
      pairwiseNotReproduced:
          PairwiseNotChecked.listFrom(json['pairwise_not_reproduced']),
      archiveCreatedAt: (json['archive_created_at'] ?? '').toString(),
      warnings: (json['warnings'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
    );
  }
}

class RecoverySession {
  final String id;

  /// `activating` from just before a restore writes anything until it is done,
  /// one whose import failed part way included: it is activated again or
  /// abandoned. `failed` is one that ended: with nothing written, or on a
  /// device that already held the identity.
  final String state;
  final String? identityAid;
  final String startedAt;
  final String completeAfter;
  final String cancelWindow;
  final String assuranceBand;
  final bool rotationDone;

  /// When the archive being restored says it was made, read from inside it
  /// once it has been proved authentic.
  final String archiveCreatedAt;

  /// Why its import stopped, as a sentence, or empty. While [state] is
  /// `activating` the recovery is still under way.
  final String error;

  /// The code it is being put back with, or empty. A recovery being put back
  /// is only ever abandoned again, which finishes that.
  final String puttingBack;

  bool get isBeingPutBack => puttingBack.isNotEmpty;

  /// Whether the recovery may be activated now. Otherwise it may be after
  /// [completeAfter], unless it [isBeingPutBack] or its archive is not held
  /// any more. A restore waits only where its Identity Agent's owner
  /// chose that it should.
  final bool canFinishNow;

  /// How many contact logs in the restored backup were not put back, because
  /// this machine already held a verified log for that contact (or the backup's
  /// row stated a key its own events do not establish). Set once the recovery
  /// is activated; 0 otherwise. A restore result screen should show it.
  final int contactLogsKept;

  /// Contacts whose pairwise identity could not be checked, and why.
  final List<PairwiseNotChecked> pairwiseUnchecked;

  /// What the restore has to tell the person, such as that this Identity
  /// Agent has no key to seal its backups to.
  final List<String> warnings;

  /// Why an activation waits or was refused, while it does, as a sentence and
  /// as the typed value a screen reads.
  final String waiting;
  final RecoveryWaitingForWitnesses? waitingFor;
  final RecoveryRefusedForDuplicity? duplicity;

  /// What the witnesses held beyond the backup, once installed.
  final WitnessedBeyondBackup? witnessedBeyondBackup;

  /// While the restore waits for the organisation's owner to sign its
  /// recovery rotation from their own device, the rotation held; null
  /// otherwise.
  final RecoveryAwaitingOwners? awaitingOwners;

  bool get isAwaitingOwners => awaitingOwners != null;

  RecoverySession({
    required this.id,
    required this.state,
    this.identityAid,
    required this.startedAt,
    required this.completeAfter,
    required this.cancelWindow,
    required this.assuranceBand,
    required this.rotationDone,
    this.archiveCreatedAt = '',
    this.error = '',
    this.puttingBack = '',
    this.canFinishNow = false,
    this.contactLogsKept = 0,
    this.pairwiseUnchecked = const [],
    this.warnings = const [],
    this.waiting = '',
    this.waitingFor,
    this.duplicity,
    this.witnessedBeyondBackup,
    this.awaitingOwners,
  });

  factory RecoverySession.fromJson(Map<String, dynamic> json) {
    return RecoverySession(
      id: json['id'] ?? '',
      state: json['state'] ?? '',
      identityAid: json['identity_aid'],
      startedAt: json['started_at'] ?? '',
      completeAfter: json['complete_after'] ?? '',
      cancelWindow: json['cancel_window'] ?? '',
      assuranceBand: json['assurance_band'] ?? '',
      rotationDone: json['rotation_done'] ?? false,
      archiveCreatedAt: (json['archive_created_at'] ?? '').toString(),
      error: (json['error'] ?? '').toString(),
      puttingBack: (json['putting_back'] ?? '').toString(),
      canFinishNow: json['can_finish_now'] == true,
      contactLogsKept: json['contact_logs_kept'] ?? 0,
      pairwiseUnchecked:
          PairwiseNotChecked.listFrom(json['pairwise_unchecked']),
      warnings: (json['warnings'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
      waiting: (json['waiting'] ?? '').toString(),
      waitingFor: json['waiting_for'] is Map<String, dynamic>
          ? RecoveryWaitingForWitnesses.fromJson(
              json['waiting_for'] as Map<String, dynamic>)
          : null,
      duplicity: json['duplicity'] is Map<String, dynamic>
          ? RecoveryRefusedForDuplicity.fromJson(
              json['duplicity'] as Map<String, dynamic>)
          : null,
      witnessedBeyondBackup:
          json['witnessed_beyond_backup'] is Map<String, dynamic>
              ? WitnessedBeyondBackup.fromJson(
                  json['witnessed_beyond_backup'] as Map<String, dynamic>)
              : null,
      awaitingOwners: json['awaiting_owners'] is Map<String, dynamic>
          ? RecoveryAwaitingOwners.fromJson(
              json['awaiting_owners'] as Map<String, dynamic>)
          : null,
    );
  }
}

class RecoveryRetrieveResult {
  final String source;
  final String archiveB64;

  /// Stands for an archive the agent fetched from a cloud destination and kept
  /// on its own disk, in place of [archiveB64] (which is then empty). Hand it
  /// to [RecoveryService.verify] and [RecoveryService.start] as `archiveRef`.
  final String? archiveRef;
  final int sizeBytes;
  final String? path;

  /// The name the archive had where it was found. Hand it to [verify] and
  /// [start] so it is checked against what the archive says of itself.
  final String? archiveName;

  RecoveryRetrieveResult({
    required this.source,
    required this.archiveB64,
    this.archiveRef,
    required this.sizeBytes,
    this.path,
    this.archiveName,
  });

  factory RecoveryRetrieveResult.fromJson(Map<String, dynamic> json) {
    return RecoveryRetrieveResult(
      source: json['source'] ?? '',
      archiveB64: json['archive_b64'] ?? '',
      archiveRef: json['archive_ref'],
      sizeBytes: json['size_bytes'] ?? 0,
      path: json['path'],
      archiveName: json['archive_name'],
    );
  }
}

class RootAidRotationStatus {
  final bool available;
  final String? message;
  final int? rotationCount;
  final String? currentRootAid;
  final String? lastRotationAt;

  RootAidRotationStatus({
    required this.available,
    this.message,
    this.rotationCount,
    this.currentRootAid,
    this.lastRotationAt,
  });

  factory RootAidRotationStatus.fromJson(Map<String, dynamic> json) {
    return RootAidRotationStatus(
      available: json['available'] ?? false,
      message: json['message'],
      rotationCount: json['rotation_count'],
      currentRootAid: json['current_root_aid'],
      lastRotationAt: json['last_rotation_at'],
    );
  }
}

class RootAidRotationResult {
  final String status;
  final String message;
  final String oldRootAid;
  final String newRootAid;
  final String newInceptionSaid;
  final String authorizationEventSaid;
  final String? backAnchorEventSaid;
  final int notificationsSent;
  final List<String> carriedForwardAids;

  RootAidRotationResult({
    required this.status,
    required this.message,
    required this.oldRootAid,
    required this.newRootAid,
    required this.newInceptionSaid,
    required this.authorizationEventSaid,
    this.backAnchorEventSaid,
    required this.notificationsSent,
    required this.carriedForwardAids,
  });

  factory RootAidRotationResult.fromJson(Map<String, dynamic> json) {
    final proof = json['continuity_proof'] as Map<String, dynamic>? ?? {};
    return RootAidRotationResult(
      status: json['status'] ?? '',
      message: json['message'] ?? '',
      oldRootAid: json['old_root_aid'] ?? '',
      newRootAid: json['new_root_aid'] ?? '',
      newInceptionSaid: proof['new_inception_said'] ?? '',
      authorizationEventSaid: proof['authorization_event_said'] ?? '',
      backAnchorEventSaid: proof['back_anchor_event_said'],
      notificationsSent: json['notifications_sent'] ?? 0,
      carriedForwardAids: (json['carried_forward_aids'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
    );
  }
}

class RecoveryService {
  final String baseUrl;
  final http.Client _client;

  /// The agent, not this computer.
  ///
  /// Recovery restores an IDENTITY, and in controller mode this installation
  /// holds none — so the local core would answer about nothing and say so as
  /// though it were the truth about the person's identity.
  ///
  /// It also needs a client that proves who is asking. Recovery is owner-only
  /// on an agent somebody reaches over a network, and the top-level http
  /// functions used here before sent nothing, so every one of these calls was
  /// refused the moment the agent was not on this machine.
  RecoveryService({String? baseUrl, http.Client? client})
      : baseUrl = baseUrl ?? TheAgentThisAppTalksTo.origin,
        _client = client ?? TheAgentThisAppTalksTo.clientFor(baseUrl);

  String get _base => '$baseUrl/api/recovery';

  /// An archive is given either whole ([archiveB64]) or by the reference the
  /// agent made when it fetched it ([archiveRef]), never both and never neither.
  static void _exactlyOneArchive(String? archiveB64, String? archiveRef) {
    final hasB64 = archiveB64 != null && archiveB64.isNotEmpty;
    final hasRef = archiveRef != null && archiveRef.isNotEmpty;
    if (hasB64 == hasRef) {
      throw ArgumentError(
          'give archiveB64 or archiveRef (from retrieve), not both and not neither');
    }
  }

  /// Checks the words against an archive without restoring anything. An
  /// archive refused for what it is, such as one without its identity's
  /// signature, throws [RecoveryRefusedTheArchive]; [start] does the same.
  Future<RecoveryVerifyResult> verify({
    required String mnemonic,
    String? archiveB64,
    String? archiveRef,
    String? passphrase,
    String? archiveName,
  }) async {
    _exactlyOneArchive(archiveB64, archiveRef);
    final resp = await _client.post(
      Uri.parse('$_base/verify'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'mnemonic': mnemonic,
        if (passphrase != null) 'passphrase': passphrase,
        if (archiveB64 != null) 'archive_b64': archiveB64,
        if (archiveRef != null) 'archive_ref': archiveRef,
        if (archiveName != null) 'archive_name': archiveName,
      }),
    );
    if (resp.statusCode != 200) {
      RecoveryRefusedTheOwnersApproveThisRestore.throwIfRefused(resp);
      RecoveryRefusedTheArchive.throwIfRefused(resp);
      throw Exception(_errorMessage(resp));
    }
    return RecoveryVerifyResult.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  Future<RecoverySession> start({
    required String mnemonic,
    String? archiveB64,
    String? archiveRef,
    String? passphrase,
    String? archiveName,
  }) async {
    _exactlyOneArchive(archiveB64, archiveRef);
    final resp = await _client.post(
      Uri.parse('$_base/start'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'mnemonic': mnemonic,
        if (passphrase != null) 'passphrase': passphrase,
        if (archiveB64 != null) 'archive_b64': archiveB64,
        if (archiveRef != null) 'archive_ref': archiveRef,
        if (archiveName != null) 'archive_name': archiveName,
      }),
    );
    if (resp.statusCode != 201) {
      RecoveryRefusedTheOwnersApproveThisRestore.throwIfRefused(resp);
      RecoveryRefusedTheArchive.throwIfRefused(resp);
      throw Exception(_errorMessage(resp));
    }
    return RecoverySession.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  /// Finishes a recovery once its waiting period has passed, with the phrase
  /// again. A restore that waits for the identity's witnesses throws
  /// [RecoveryWaitingForWitnesses] (ask again later: it resumes where it
  /// stopped), one refused because the key log is duplicitous throws
  /// [RecoveryRefusedForDuplicity], and one refused for what the archive is
  /// (it is not signed by its identity, say) throws
  /// [RecoveryRefusedTheArchive].
  Future<RecoverySession> activate(
    String id, {
    required String mnemonic,
    String? passphrase,
  }) async {
    final resp = await _client.post(
      Uri.parse('$_base/sessions/$id/activate'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'mnemonic': mnemonic,
        if (passphrase != null) 'passphrase': passphrase,
      }),
    );
    if (resp.statusCode == 200) {
      return RecoverySession.fromJson(
          jsonDecode(resp.body) as Map<String, dynamic>);
    }
    // A machine that cannot hold the identity's root seed is refused before
    // anything is written, and that answer must reach a screen as itself
    // rather than as a bare failure.
    RootSeedRefused.throwIfRefused(resp);
    RecoveryRefusedTheOwnersApproveThisRestore.throwIfRefused(resp);
    RecoveryRefusedTheArchive.throwIfRefused(resp);
    throw _activationRefusal(resp);
  }

  /// Asks what became of the restore this device approved, [exchangeId].
  /// Where the restore waits for the owners, this device's own Identity
  /// Agent signs its rotation, or opens the owners' ceremony that makes it
  /// and answers each owner's invitation ([RestoreOutcome.invitations]).
  /// [abandonEarlier] is the person's confirmation that a different rotation
  /// this device signed from the same event was never finished.
  Future<RestoreOutcome> restoreOutcome(String exchangeId,
      {bool abandonEarlier = false}) async {
    final resp = await _client.post(
      Uri.parse('$baseUrl/api/restore/device/outcome'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'exchange_id': exchangeId,
        if (abandonEarlier) 'abandon_earlier': true,
      }),
    );
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return RestoreOutcome.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  /// Abandons a restore that began and cannot finish, or whose import failed,
  /// putting back what it wrote. Only the person at the device the restore runs on may, and only
  /// while its recovery rotation is not made: past it the core refuses, and
  /// the restore can only be finished, or neither while a witness shows
  /// another event of the identity in conflict with that rotation.
  Future<void> abandon(String id) async {
    final resp = await _client.post(Uri.parse('$_base/sessions/$id/abandon'));
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
  }

  Exception _activationRefusal(http.Response resp) {
    try {
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      if (body['waiting_for'] is Map<String, dynamic>) {
        return RecoveryWaitingForWitnesses.fromJson(
            body['waiting_for'] as Map<String, dynamic>);
      }
      if (body['duplicity'] is Map<String, dynamic>) {
        return RecoveryRefusedForDuplicity.fromJson(
            body['duplicity'] as Map<String, dynamic>);
      }
      if (body['cannot_finish'] is Map<String, dynamic>) {
        return RecoveryCannotFinish(RecoveryWaitingForWitnesses.fromJson(
            body['cannot_finish'] as Map<String, dynamic>));
      }
      if (body['ownership_changed'] is Map<String, dynamic>) {
        final o = body['ownership_changed'] as Map<String, dynamic>;
        return RecoveryRefusedOwnershipChanged(
            at: o['at'] ?? 0, digest: (o['digest'] ?? '').toString());
      }
      final code = '${body['code'] ?? ''}';
      if (RecoveryRefusedTheOwnersMustSign.codes.contains(code)) {
        return RecoveryRefusedTheOwnersMustSign(
            code, '${body['details'] ?? body['error'] ?? code}');
      }
    } catch (_) {}
    return Exception(_errorMessage(resp));
  }

  Future<RecoverySession> getSession(String id) async {
    final resp = await _client.get(Uri.parse('$_base/sessions/$id'));
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return RecoverySession.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  /// Every recovery this Identity Agent is holding, so a screen can offer to resume
  /// one that outlived the window it was started in.
  Future<List<RecoverySession>> listSessions() async {
    final resp = await _client.get(Uri.parse('$_base/sessions'));
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    final body = jsonDecode(resp.body) as Map<String, dynamic>;
    return (body['sessions'] as List<dynamic>? ?? [])
        .map((s) => RecoverySession.fromJson(s as Map<String, dynamic>))
        .toList();
  }

  /// Stops a recovery during its cancel window, answering the session in its
  /// new state. No phrase is asked for, on purpose: the window exists so
  /// somebody who did NOT start the recovery can stop it.
  Future<RecoverySession> cancel(String id) async {
    final resp = await _client.post(Uri.parse('$_base/sessions/$id/cancel'));
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return RecoverySession.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  Future<RecoveryRetrieveResult> retrieveFromLocal(String localPath) async {
    return _retrieve({'source': 'local_file', 'local_path': localPath});
  }

  Future<RecoveryRetrieveResult> retrieveFromBackupOnly({
    required String identityAid,
    String? archiveName,
  }) async {
    return _retrieve({
      'source': 'backup_only_device',
      'identity_aid': identityAid,
      if (archiveName != null) 'archive_name': archiveName,
    });
  }

  Future<RecoveryRetrieveResult> retrieveFromCloud(String cloudRef) async {
    return _retrieve({'source': 'cloud', 'cloud_ref': cloudRef});
  }

  Future<RecoveryRetrieveResult> _retrieve(Map<String, dynamic> body) async {
    final resp = await _client.post(
      Uri.parse('$_base/retrieve'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return RecoveryRetrieveResult.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  Future<RootAidRotationStatus> rootAidRotationStatus() async {
    final resp =
        await _client.get(Uri.parse('$_base/root-aid-rotation/status'));
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return RootAidRotationStatus.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  /// Has the core build the three events of a break-glass root rotation and add
  /// none of them: the new root's founding, the old root's rotation, and the new
  /// root's first interaction. The caller checks and signs each (ADR-061).
  /// [newRoot] and [oldRoot] are `{k: [key], n: [classical digest, post-quantum
  /// digest]}`. [newRoot] may also carry what any founding carries: `a` (its
  /// anchors, the messaging keyset among them), `owner_aid`, and its witnesses
  /// `b` with threshold `bt` (the old root's, when `b` is absent). [oldRoot]
  /// also names `after`, the last establishment event or an interaction the
  /// person keeps; the rotation supersedes every interaction after it.
  Future<Map<String, dynamic>> prepareRootAidRotation({
    required Map<String, dynamic> newRoot,
    required Map<String, dynamic> oldRoot,
  }) async {
    final resp = await _client.post(
      Uri.parse('$_base/root-aid-rotation/prepare'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'new_root': newRoot, 'old_root': oldRoot}),
    );
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
  }

  /// Commits the three prepared events, each `{raw_b64, sigs}`, signed by the
  /// key it needs. The core adds nothing unless all three are signed.
  Future<RootAidRotationResult> rotateRootAid({
    required String recoverySessionId,
    required Map<String, dynamic> newRootFounding,
    required Map<String, dynamic> oldRootRotation,
    required Map<String, dynamic> newRootInteraction,
    List<String> carryForwardAids = const [],
    int witnessThreshold = 0,
  }) async {
    final resp = await _client.post(
      Uri.parse('$_base/root-aid-rotation'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'recovery_session_id': recoverySessionId,
        'new_root_founding': newRootFounding,
        'old_root_rotation': oldRootRotation,
        'new_root_interaction': newRootInteraction,
        if (carryForwardAids.isNotEmpty) 'carry_forward_aids': carryForwardAids,
        if (witnessThreshold > 0) 'witness_threshold': witnessThreshold,
      }),
    );
    if (resp.statusCode != 200) {
      throw Exception(_errorMessage(resp));
    }
    return RootAidRotationResult.fromJson(
        jsonDecode(resp.body) as Map<String, dynamic>);
  }

  String _errorMessage(http.Response resp) {
    try {
      final body = jsonDecode(resp.body) as Map<String, dynamic>;
      final details = body['details'] ?? body['error'] ?? body['message'];
      if (details != null) return '$details (${resp.statusCode})';
    } catch (_) {}
    return 'Recovery request failed (${resp.statusCode}): ${resp.body}';
  }
}
