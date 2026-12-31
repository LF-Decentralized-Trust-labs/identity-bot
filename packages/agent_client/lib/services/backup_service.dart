import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:http/http.dart' as http;
import '../crypto/blake3_in_pieces.dart';
import '../crypto/owner_signature.dart';
import 'the_agent_this_app_talks_to.dart';
import 'the_owner_at_this_computer.dart';

class BackupDestination {
  final String id;
  final String type;
  final String label;
  final String? localPath;
  final String? pairedUrl;
  final bool iaGated;
  final bool enabled;
  final String? lastSuccessAt;
  final String? lastError;

  /// Whether the owner has said this destination is not in the same place as
  /// the machine backing up to it.
  ///
  /// Only a person can answer it. The agent knows what KIND of thing a
  /// destination is and never where it physically sits, so a machine at a
  /// relative's house and one on the same desk look identical to it — and two
  /// copies in one room is a copy, not a backup, however healthy everything
  /// else looks.
  final bool elsewhere;

  BackupDestination({
    required this.id,
    required this.type,
    required this.label,
    this.localPath,
    this.pairedUrl,
    this.iaGated = false,
    this.enabled = true,
    this.elsewhere = false,
    this.lastSuccessAt,
    this.lastError,
  });

  factory BackupDestination.fromJson(Map<String, dynamic> json) {
    return BackupDestination(
      id: json['id'] ?? '',
      type: json['type'] ?? '',
      label: json['label'] ?? '',
      localPath: json['local_path'],
      pairedUrl: json['paired_url'],
      iaGated: json['ia_gated'] ?? false,
      enabled: json['enabled'] ?? true,
      elsewhere: json['elsewhere'] ?? false,
      lastSuccessAt: json['last_success_at'],
      lastError: json['last_error'],
    );
  }

  Map<String, dynamic> toJson() => {
        'id': id,
        'type': type,
        'label': label,
        if (localPath != null) 'local_path': localPath,
        if (pairedUrl != null) 'paired_url': pairedUrl,
        'ia_gated': iaGated,
        // Sent back deliberately. This map is a whitelist and the agent
        // decodes onto what it has stored, so a field left out of it is one
        // the owner can never change — and for this one, only they can
        // answer it at all.
        'elsewhere': elsewhere,
        'enabled': enabled,
      };
}

/// One backup run, as the core recorded it.
class BackupRun {
  final String id;
  final String timestamp;
  final int sizeBytes;
  final String snapshotType;
  final bool success;
  final List<String> destinations;
  final String? error;

  /// This archive was reopened and its contents checked before it was kept,
  /// on a person's device whose root seed makes its identity's key. A run
  /// without it succeeded at making a file, which is a different claim.
  final bool verified;

  /// On a machine with owners, which cannot reopen what it writes: the archive
  /// was decrypted with its content key before that key was discarded, and
  /// held what was collected. Not verification: no owner's key was shown to
  /// open it.
  final bool checkedAtCreation;

  /// It reached somewhere losing this device does not reach.
  final bool offDevice;

  /// It restores on its own. An incremental one does not, however recent.
  final bool selfSufficient;

  BackupRun({
    required this.id,
    required this.timestamp,
    required this.sizeBytes,
    required this.snapshotType,
    required this.success,
    required this.destinations,
    this.error,
    this.verified = false,
    this.checkedAtCreation = false,
    this.offDevice = false,
    this.selfSufficient = false,
  });

  factory BackupRun.fromJson(Map<String, dynamic> json) => BackupRun(
        id: json['id'] ?? '',
        timestamp: json['timestamp'] ?? '',
        sizeBytes: json['size_bytes'] ?? 0,
        snapshotType: json['snapshot_type'] ?? '',
        success: json['success'] ?? false,
        destinations: List<String>.from(json['destinations'] ?? const []),
        error: json['error'],
        verified: json['verified'] ?? false,
        checkedAtCreation: json['checked_at_creation'] ?? false,
        offDevice: json['off_device'] ?? false,
        selfSufficient: json['self_sufficient'] ?? false,
      );
}

class BackupStatus {
  final bool enabled;

  /// The last backup run to destinations. A copy written to the device by
  /// [BackupService.exportNow] is not one; see [lastCopyOnDeviceAt].
  final String? lastBackupAt;
  final String health;
  final List<BackupDestination> destinations;
  final String? redundancyWarning;
  final String? antiDeadlockWarning;
  final int consecutiveFailures;

  /// The most recent archive that was reopened and proven to open.
  ///
  /// Null means no archive has ever been proven to open — which is not the
  /// same as no archive existing, and is the more alarming of the two.
  final String? lastVerifiedAt;

  /// How the newest archive was verified, or null when it was not.
  ///
  /// `this-device-key`: on a person's device whose root seed makes its
  /// identity's key, the archive was reopened with that seed, which is the one
  /// the recovery words produce, so a fresh device given the words opens it.
  /// `an-owners-device`: on an Identity Agent with owners, an owner's device
  /// opened one of its backups (see [ownersCheck]). Nothing else is called
  /// verified.
  final String? verifiedBy;

  /// The most recent archive that reached somewhere the loss of this device
  /// does not reach. Null means every archive ever made is on the machine
  /// that made it, which is a copy rather than a backup.
  final String? lastOffDeviceAt;

  /// When the newest complete copy written to the device the Identity Agent
  /// runs on was made, or null when there is none. A copy, not a backup run:
  /// it went nowhere else.
  final String? lastCopyOnDeviceAt;

  /// A marker of what a copy of this Identity Agent must hold that nothing
  /// but a backup brings back (an owner identity, a contact's own identifier,
  /// the owners its archives are sealed to). It changes whenever that does.
  /// It is compared for equality and read no other way.
  ///
  /// Whoever keeps a copy somewhere else reads this BEFORE asking for the
  /// copy and keeps it beside the copy; that copy is behind once the marker
  /// here is another. Null when the Identity Agent did not say, and then
  /// nothing is known about any copy: see [copyOnDeviceIsKnownToBeCurrent].
  final String? mustHold;

  /// The copy [lastCopyOnDeviceAt] speaks of was made before what a copy
  /// must hold last changed, so a device restored from it would lack what
  /// changed. The Identity Agent makes a new copy without being asked, and
  /// says this until it has.
  final bool copyOnDeviceIsBehind;

  /// Whether the newest copy on the device is known to hold everything a
  /// copy must hold now. False when it is behind, and false when the
  /// Identity Agent did not say what a copy must hold: not known is not
  /// current.
  bool get copyOnDeviceIsKnownToBeCurrent =>
      (lastCopyOnDeviceAt ?? '').isNotEmpty &&
      (mustHold ?? '').isNotEmpty &&
      !copyOnDeviceIsBehind;

  /// Whether a copy kept elsewhere, made while the marker was [madeUnder],
  /// is known to hold everything a copy must hold now. False when either
  /// marker is missing.
  bool aCopyMadeUnderIsCurrent(String? madeUnder) =>
      (mustHold ?? '').isNotEmpty && madeUnder == mustHold;

  /// What is missing, in the core's own plain words, or null when nothing is.
  final String? protection;

  /// What a fire, a burglary or a flood in one place would take, or null when
  /// something would survive it.
  ///
  /// Its own field beside [protection] rather than folded into it, because
  /// they answer different questions — losing a machine, losing a room — and
  /// somebody can be fine on the first and ruined on the second. It also
  /// carries the reason health goes yellow in the commonest arrangement there
  /// is: a paired machine becomes a destination on its own, and two machines
  /// in one room is what most people will have.
  final String? localDisaster;

  /// What a restore onto this machine left out and it still lacks, so a
  /// screen can ask the owner for each. Empty when a restore left nothing
  /// behind.
  final List<String> setAgainAfterRestore;

  /// Set where the Identity Agent writes no backup, because nothing but the
  /// device it runs on could open one: it has an identity, has no owner whose
  /// key a backup is sealed to, and is not a person's device whose root seed
  /// makes its identity's key. The code is `nothing_else_could_open_it`, or
  /// `words_from_an_earlier_version` on a person's device whose seed an
  /// earlier version was handed and whose 24 words have not been held there
  /// since, or `cannot_sign_as_the_identity` where the Identity Agent does
  /// not hold its identity's own key and so cannot sign a backup, which no
  /// restore would take unsigned; the reason is the core's own sentence. Null where it writes
  /// backups. A screen shows this as "not backed up", with the reason.
  final ({String code, String reason})? notBackedUp;

  /// On an Identity Agent with owners that has written a backup: whether an
  /// owner's device has opened one. Such an Identity Agent cannot open its
  /// own backups, so it never says it verified one. [state] is
  /// `written_not_yet_opened_by_an_owner`, or `verified_by_an_owner` with
  /// [at] the time an owner's device opened one. Null on a person's device.
  final ({String state, String? at})? ownersCheck;

  /// Whether [ownersCheck] says an owner's device has opened a backup.
  bool get verifiedByAnOwner => ownersCheck?.state == 'verified_by_an_owner';

  final List<BackupRun> history;

  /// What became of the copy an owner's device carries home: when one was
  /// last handed over whole, and when and why the last one that failed did.
  /// Handed over is not kept: only the device that took it knows it saved
  /// the file. Null when none was ever asked for.
  final ({
    String? handedOverAt,
    String? failedAt,
    String failure,
    String failureCode
  })? ownersCopy;

  /// Each kind of backup that began and did not finish,
  /// with how many times running and when it is next begun without a person
  /// asking. Empty when none did.
  final List<({String kind, int times, String? nextTryAt})> didNotFinish;

  /// The copy kept on the Identity Agent's own device could not be made
  /// again for want of room; the one before is still there. Null otherwise.
  final ({String? at, int neededBytes, int freeBytes})? copyOnDeviceHasNoRoom;

  BackupStatus({
    required this.enabled,
    this.lastBackupAt,
    required this.health,
    required this.destinations,
    this.redundancyWarning,
    this.antiDeadlockWarning,
    this.consecutiveFailures = 0,
    this.lastVerifiedAt,
    this.verifiedBy,
    this.lastOffDeviceAt,
    this.lastCopyOnDeviceAt,
    this.mustHold,
    this.copyOnDeviceIsBehind = false,
    this.protection,
    this.localDisaster,
    this.setAgainAfterRestore = const [],
    this.notBackedUp,
    this.ownersCheck,
    this.history = const [],
    this.ownersCopy,
    this.didNotFinish = const [],
    this.copyOnDeviceHasNoRoom,
  });

  /// Whether anything at all has ever been backed up. Distinguishes "not set
  /// up" from "set up and failing", which look identical if you only read
  /// [health] and are the opposite of each other to act on.
  bool get everRan => (lastBackupAt ?? '').isNotEmpty;

  /// Whether this is genuinely good news right now.
  ///
  /// All three things must have happened AND the agent must still grade it
  /// green. Presence alone is a claim about the past.
  bool get isReassuring =>
      everRan &&
      (lastOffDeviceAt ?? '').isNotEmpty &&
      (lastVerifiedAt ?? '').isNotEmpty &&
      agentSaysHealthy;

  /// Whether the agent itself considers this healthy.
  ///
  /// The three facts below say whether something ever happened; HEALTH says
  /// whether it is still true. The agent grades red on three consecutive
  /// failures, red when nothing has left this device in 72 hours, and yellow
  /// when nothing has been checked in a week — none of which presence can see.
  ///
  /// Without this the summary was computed from presence alone, so an identity
  /// whose every destination had been failing for months, with an off-device
  /// copy six months stale, read as "backed up, off this device, and checked
  /// that it opens". The agent was saying red the whole time and nothing asked.
  bool get agentSaysHealthy => health == 'green';

  /// The one sentence this status is worth. Written here rather than in each
  /// screen so both apps say the same true thing, and so no screen can
  /// accidentally summarise a red status optimistically.
  String get plainSummary {
    if (!everRan) {
      return enabled
          ? 'Backup is on, and nothing has been written yet'
          : 'Not set up yet - no backup has been made';
    }
    if ((lastOffDeviceAt ?? '').isEmpty) {
      return 'Backed up, but only onto this device';
    }
    if ((lastVerifiedAt ?? '').isEmpty) {
      return 'Backed up off this device, never checked that it opens';
    }
    // Everything has happened at least once. Whether it is still true is a
    // different question, and it is the agent's to answer.
    if (health == 'red') {
      return consecutiveFailures > 0
          ? 'Backed up before, but the last $consecutiveFailures attempts failed'
          : 'Backed up before, but not recently enough to rely on';
    }
    if (health == 'yellow') {
      return 'Backed up, and it has been a while since that was checked';
    }
    return 'Backed up, off this device, and checked that it opens';
  }

  factory BackupStatus.fromJson(Map<String, dynamic> json) {
    return BackupStatus(
      enabled: json['enabled'] ?? false,
      lastBackupAt: json['last_backup_at'],
      health: json['health'] ?? 'red',
      destinations: (json['destinations'] as List<dynamic>? ?? [])
          .map((d) => BackupDestination.fromJson(d as Map<String, dynamic>))
          .toList(),
      redundancyWarning: json['redundancy_warning'],
      antiDeadlockWarning: json['anti_deadlock_warning'],
      consecutiveFailures: json['consecutive_failures'] ?? 0,
      lastVerifiedAt: json['last_verified_at'],
      verifiedBy: json['verified_by'],
      lastOffDeviceAt: json['last_off_device_at'],
      lastCopyOnDeviceAt: json['last_copy_on_device_at'],
      mustHold: json['must_hold'],
      copyOnDeviceIsBehind: json['copy_on_device_is_behind'] == true,
      protection: json['protection'],
      localDisaster: json['local_disaster'],
      setAgainAfterRestore:
          (json['set_again_after_restore'] as List<dynamic>? ?? const [])
              .map((e) => e.toString())
              .toList(),
      notBackedUp: _notBackedUp(json['not_backed_up']),
      ownersCheck: _ownersCheck(json['owners_check']),
      history: (json['history'] as List<dynamic>? ?? const [])
          .map((h) => BackupRun.fromJson(h as Map<String, dynamic>))
          .toList(),
      ownersCopy: _ownersCopy(json['owners_copy']),
      didNotFinish: [
        for (final d in json['did_not_finish'] as List<dynamic>? ?? const [])
          if (d is Map)
            (
              kind: (d['kind'] ?? '').toString(),
              times: d['times'] is int ? d['times'] as int : 0,
              nextTryAt: _text(d['next_try_at'])
            )
      ],
      copyOnDeviceHasNoRoom: _noRoom(json['copy_on_device_has_no_room']),
    );
  }

  static String? _text(Object? said) {
    final text = (said ?? '').toString();
    return text.isEmpty ? null : text;
  }

  static ({
    String? handedOverAt,
    String? failedAt,
    String failure,
    String failureCode
  })? _ownersCopy(Object? said) {
    if (said is! Map) return null;
    return (
      handedOverAt: _text(said['last_handed_over_at']),
      failedAt: _text(said['last_failed_at']),
      failure: (said['last_failure'] ?? '').toString(),
      failureCode: (said['last_failure_code'] ?? '').toString()
    );
  }

  static ({String? at, int neededBytes, int freeBytes})? _noRoom(Object? said) {
    if (said is! Map) return null;
    return (
      at: _text(said['at']),
      neededBytes:
          said['needed_bytes'] is int ? said['needed_bytes'] as int : 0,
      freeBytes: said['free_bytes'] is int ? said['free_bytes'] as int : 0
    );
  }

  static ({String code, String reason})? _notBackedUp(Object? said) {
    if (said is! Map) return null;
    return (
      code: (said['code'] ?? '').toString(),
      reason: (said['reason'] ?? '').toString()
    );
  }

  static ({String state, String? at})? _ownersCheck(Object? said) {
    if (said is! Map) return null;
    final at = said['at'];
    return (
      state: (said['state'] ?? '').toString(),
      at: at == null || '$at'.isEmpty ? null : '$at'
    );
  }
}

class BackupConfig {
  /// The tiers every backup is collected with, whatever a request names.
  static const everyTier = ['tier1', 'tier2', 'tier3'];

  bool enabled;
  List<String> defaultTiers;
  List<BackupDestination> destinations;
  bool scheduleDaily;
  bool wifiOnlyTier23;
  String recoveryPreset;

  BackupConfig({
    this.enabled = false,
    this.defaultTiers = everyTier,
    this.destinations = const [],
    this.scheduleDaily = true,
    this.wifiOnlyTier23 = true,
    this.recoveryPreset = 'seed',
  });

  factory BackupConfig.fromJson(Map<String, dynamic> json) {
    return BackupConfig(
      enabled: json['enabled'] ?? false,
      defaultTiers: List<String>.from(json['default_tiers'] ?? everyTier),
      destinations: (json['destinations'] as List<dynamic>? ?? [])
          .map((d) => BackupDestination.fromJson(d as Map<String, dynamic>))
          .toList(),
      scheduleDaily: json['schedule_daily'] ?? true,
      wifiOnlyTier23: json['wifi_only_tier23'] ?? true,
      recoveryPreset: json['recovery_preset'] ?? 'seed',
    );
  }

  Map<String, dynamic> toJson() => {
        'enabled': enabled,
        'default_tiers': defaultTiers,
        'destinations': destinations.map((d) => d.toJson()).toList(),
        'schedule_daily': scheduleDaily,
        'wifi_only_tier23': wifiOnlyTier23,
        'recovery_preset': recoveryPreset,
      };
}

/// What one machine holds for one other identity.
///
/// Metadata and nothing else, deliberately. Somebody hosting archives needs to
/// manage disk and notice a backup that stopped arriving; they must never be
/// able to read what they hold.
class HeldArchives {
  final String identityAid;
  final int archives;
  final int totalBytes;

  /// When the last archive arrived. What makes a stalled backup visible - an
  /// identity that stopped pushing months ago looks exactly like a healthy one
  /// if all you show is a count.
  final String? lastArrivedAt;

  HeldArchives({
    required this.identityAid,
    required this.archives,
    required this.totalBytes,
    this.lastArrivedAt,
  });

  factory HeldArchives.fromJson(Map<String, dynamic> json) => HeldArchives(
        identityAid: json['identity_aid'] ?? '',
        archives: json['archives'] ?? 0,
        totalBytes: json['total_bytes'] ?? 0,
        lastArrivedAt: json['last_arrived_at'],
      );
}

/// What this machine has volunteered to hold for other identities.
class HoldingOffer {
  /// Whether it holds anything for anyone. False until somebody says otherwise,
  /// so a machine never starts holding strangers' data by being upgraded.
  final bool accepting;

  /// Whether it takes on identities it does not already hold. Separate from
  /// [accepting] on purpose: turning this off must not stop the deltas of
  /// somebody already relying on this machine, or they are left with a
  /// destination that holds only their first archive.
  final bool acceptingNewIdentities;

  /// Disk this machine will not fill with other people's archives. Hosting a
  /// backup is a favour and must not cost somebody a working computer.
  final int reserveBytes;

  const HoldingOffer({
    this.accepting = false,
    this.acceptingNewIdentities = false,
    this.reserveBytes = 5 * 1024 * 1024 * 1024,
  });

  factory HoldingOffer.fromJson(Map<String, dynamic> json) => HoldingOffer(
        accepting: json['accepting'] ?? false,
        acceptingNewIdentities: json['accepting_new_identities'] ?? false,
        reserveBytes: json['reserve_bytes'] ?? 5 * 1024 * 1024 * 1024,
      );

  Map<String, dynamic> toJson() => {
        'accepting': accepting,
        'accepting_new_identities': acceptingNewIdentities,
        'reserve_bytes': reserveBytes,
      };

  HoldingOffer copyWith({
    bool? accepting,
    bool? acceptingNewIdentities,
    int? reserveBytes,
  }) =>
      HoldingOffer(
        accepting: accepting ?? this.accepting,
        acceptingNewIdentities:
            acceptingNewIdentities ?? this.acceptingNewIdentities,
        reserveBytes: reserveBytes ?? this.reserveBytes,
      );
}

class BackupService {
  /// The agent, not this computer.
  ///
  /// An archive is of the IDENTITY, so it is made and read where the identity
  /// is. In controller mode the local core holds none, and every call here
  /// would have described an empty agent as though it were the person's.
  static String get _agent => TheAgentThisAppTalksTo.origin;
  static String get _base => '$_agent/api/backup';
  static String get _recovery => '$_agent/api/recovery';

  /// A client that proves who is asking.
  ///
  /// Backup routes are owner-only, and the top-level http functions used here
  /// before sent nothing — so on an agent reached over a network every one of
  /// these was correctly refused, which is the state this whole class was
  /// unusable in.
  static http.Client get _client => TheAgentThisAppTalksTo.clientFor(_agent);

  /// Who holds a share of this identity's recovery.
  static Future<WhoHoldsYourRecovery> getWhoHoldsYourRecovery() async {
    final resp = await _client.get(Uri.parse('$_recovery/who-holds-this'));
    if (resp.statusCode != 200) {
      throw Exception(
          'Could not read who holds your recovery: ${resp.statusCode}');
    }
    return WhoHoldsYourRecovery.fromJson(jsonDecode(resp.body));
  }

  /// Records who holds a share, and answers with what that choice costs.
  ///
  /// A refusal comes back as the agent's own sentence rather than a status
  /// code, because everything refused here is refused for a reason somebody
  /// can act on — a threshold nobody could ever satisfy, a holder named at an
  /// email address, a passphrase standing alone. Showing "400" instead would
  /// throw away the only useful part.
  static Future<WhoHoldsYourRecovery> setWhoHoldsYourRecovery(
      WhoHoldsYourRecovery choice) async {
    final resp = await _client.put(
      Uri.parse('$_recovery/who-holds-this'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(choice.toJson()),
    );
    if (resp.statusCode != 200) {
      throw Exception(_whyItWasRefused(resp.body, resp.statusCode));
    }
    return WhoHoldsYourRecovery.fromJson(jsonDecode(resp.body));
  }

  /// The agent's own explanation, or something honest when there is not one.
  static String _whyItWasRefused(String body, int status) {
    try {
      final decoded = jsonDecode(body);
      if (decoded is Map) {
        for (final key in ['details', 'detail', 'error']) {
          final v = decoded[key];
          if (v is String && v.isNotEmpty) return v;
        }
      }
    } catch (_) {
      // Falls through to the status, which is all there is to say.
    }
    return 'Your Identity Agent would not save this setting ($status).';
  }

  static Future<BackupStatus> getStatus() async {
    final resp = await _client.get(Uri.parse('$_base/status'));
    if (resp.statusCode != 200) {
      throw Exception('Backup status failed: ${resp.statusCode}');
    }
    return BackupStatus.fromJson(jsonDecode(resp.body) as Map<String, dynamic>);
  }

  static Future<BackupConfig> getConfig() async {
    final resp = await _client.get(Uri.parse('$_base/config'));
    if (resp.statusCode != 200) throw Exception('Load config failed');
    return BackupConfig.fromJson(jsonDecode(resp.body) as Map<String, dynamic>);
  }

  static Future<void> saveConfig(BackupConfig config) async {
    final resp = await _client.put(
      Uri.parse('$_base/config'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(config.toJson()),
    );
    if (resp.statusCode != 200) throw Exception('Save config failed');
  }

  /// Writes a complete copy of the backup to the device the Identity Agent runs
  /// on, and sends nothing anywhere.
  ///
  /// The copy restores on its own, is written every time, and `path` names the
  /// file. Only the newest two are kept. What reaches a destination is the
  /// schedule's alone ([requestScheduledRun]).
  ///
  /// Deliberately does not send the recovery phrase, and no longer accepts one.
  /// A delegated device seals to the recovery public keys it was given at
  /// pairing; a root device reads its own wrapped seed off disk. Sending the
  /// words would put a second copy of the identity on the wire and derive the
  /// same key that would have been derived anyway.
  static Future<Map<String, dynamic>> exportNow({
    String? passphrase,
    String? destPath,
  }) async {
    final resp = await _client.post(
      Uri.parse('$_base/export'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        if (passphrase != null) 'passphrase': passphrase,
        if (destPath != null) 'dest_path': destPath,
      }),
    );
    // No copy is written that nothing but the device it is on could open
    // (`nothing_else_could_open_it`): nothing was attempted, and asking again
    // changes nothing. The same holds for a copy the Identity Agent cannot
    // sign as its identity (`cannot_sign_as_the_identity`): no restore takes
    // an unsigned one. The person is shown the core's reason.
    final code = _codeOf(resp.body);
    if (resp.statusCode == 409 &&
        (code == BackupImpossible.nothingElseCouldOpenIt ||
            code == BackupImpossible.wordsFromAnEarlierVersion ||
            code == BackupImpossible.cannotSignAsTheIdentity)) {
      throw BackupImpossible(_reasonOf(resp.body), code: code);
    }
    if (resp.statusCode != 200) {
      final body = resp.body;
      throw Exception('Export failed: $body');
    }
    return jsonDecode(resp.body) as Map<String, dynamic>;
  }

  static Future<void> addDestination(BackupDestination dest) async {
    final resp = await _client.post(
      Uri.parse('$_base/destinations'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'destination': dest.toJson()}),
    );
    if (resp.statusCode != 200) throw Exception('Add destination failed');
  }

  static Future<void> removeDestination(String id) async {
    final resp = await _client
        .delete(Uri.parse('$_base/destinations/${Uri.encodeComponent(id)}'));
    // 204 is what this route actually answers. Checking only for 200 threw on
    // every successful removal, so somebody saw "could not remove that
    // destination" having just removed it - and would reasonably try again.
    if (resp.statusCode != 204 && resp.statusCode != 200) {
      throw Exception('Could not remove that destination: ${resp.body}');
    }
  }

  /// Turns backup on, and starts the daily schedule.
  ///
  /// This is the switch nothing in either app could reach. Backup shipped
  /// `enabled: false` with no caller anywhere that set it true, so the whole
  /// subsystem was unreachable by design rather than by oversight — every
  /// other route worked and none of them would ever be called on a timer.
  ///
  /// Reads the config first and writes it back changed, rather than sending a
  /// fresh one: a blank config would silently drop the destinations somebody
  /// had already added.
  static Future<void> turnOn({bool daily = true}) async {
    final cfg = await getConfig();
    cfg.enabled = true;
    cfg.scheduleDaily = daily;
    await saveConfig(cfg);
  }

  static Future<void> turnOff() async {
    final cfg = await getConfig();
    cfg.enabled = false;
    await saveConfig(cfg);
  }

  /// Asks for a backup on the schedule's terms - debounced by five minutes.
  ///
  /// This is the only way to ask for a backup that reaches the destinations.
  /// [exportNow] writes a copy to the device and sends nothing anywhere. A
  /// button should say which it does: a person told "scheduled" who goes and
  /// checks within five minutes finds nothing yet.
  ///
  /// Throws [BackupImpossible] when the Identity Agent has no way to reach
  /// its own root seed, or writes no backup because nothing but its own
  /// device could open one ([BackupImpossible.code] says which). The core
  /// checks that before answering rather than reporting "scheduled" for a run
  /// that will skip quietly minutes later.
  static Future<void> requestScheduledRun() async {
    final resp = await _client.post(Uri.parse('$_base/trigger'));
    if (resp.statusCode == 409) {
      final code = _codeOf(resp.body);
      throw BackupImpossible(
          code.isEmpty ? _detailOf(resp.body) : _reasonOf(resp.body),
          code: code.isEmpty ? null : code);
    }
    if (resp.statusCode != 200) throw Exception('Trigger failed: ${resp.body}');
  }

  /// Fetches back what a destination is holding, for a restore.
  ///
  /// The archive comes as its own bytes, not base64 inside JSON, so it is not
  /// held three times over. `archive_bytes` is the sealed archive and
  /// `object_key` the name it had in the destination.
  static Future<Map<String, dynamic>> pullFrom(String destId) async {
    final resp = await _client.post(Uri.parse('$_base/pull/$destId'));
    if (resp.statusCode != 200) {
      throw Exception('Could not fetch from that destination: ${resp.body}');
    }
    final key = resp.headers['x-archive-object-key'];
    return {
      'object_key': key == null ? '' : Uri.decodeComponent(key),
      'size_bytes': resp.bodyBytes.length,
      'archive_bytes': resp.bodyBytes,
    };
  }

  /// Brings the identity's backup to this computer, as a complete archive that
  /// only its owners can open, into a file in the folder [into].
  ///
  /// For a controller of an Identity Agent on a machine the owner rents, so the
  /// owner can keep its backup on a device of their own. The core hands over
  /// nothing it could open itself: when the archive has any other way in, the
  /// answer is [OwnersCopy.refusal], in words a screen can show as they are.
  ///
  /// The archive is written to the file as it arrives and never held whole:
  /// it can be larger than this computer has memory to spare. Its Blake3
  /// digest is computed as it goes. A download whose length or digest does
  /// not match what the core said is removed and refused, never returned as
  /// a backup. What is returned is a file whose name begins
  /// [arrivingPrefix]; whoever asked reads its header and gives it its name,
  /// or deletes it.
  ///
  /// [askedByAPerson] says a person pressed for it. The core tries again
  /// once for a person where it would make whatever asks by itself wait
  /// ([OwnersCopy.aBackupDidNotFinish]).
  ///
  /// [client] is for tests; the default signs as this computer.
  static Future<OwnersCopy> bringOwnersCopy(
      {required String into,
      bool askedByAPerson = false,
      http.Client? client}) async {
    final request = http.Request('POST', Uri.parse('$_base/owners-copy'));
    if (askedByAPerson) {
      // In the body, which is what this computer signs.
      request.headers['Content-Type'] = 'application/json';
      request.body = jsonEncode({'asked': 'by-a-person'});
    }
    // Nothing arrives while the copy is made, so the answer is waited for
    // as long as the core may take to make one, and no longer.
    final http.StreamedResponse resp;
    try {
      resp = await (client ?? _client).send(request).timeout(anAnswerMayTake);
    } on TimeoutException {
      return const OwnersCopy._refused(
          'the Identity Agent did not answer, so no backup was brought: ask for it again');
    }
    if (resp.statusCode != 200) {
      final body =
          await _aShortAnswer(resp.stream.timeout(aLineMayBeSilentFor));
      if (resp.statusCode == 409) {
        return OwnersCopy._refused(_detailOf(body),
            code: _codeOf(body), details: _detailsOf(body));
      }
      throw Exception('Could not bring the backup here: $body');
    }
    // A download cut short is not a backup. The core says how long the
    // archive is and what its digest is, and both are checked before the
    // file is handed back.
    const cutShort = OwnersCopy._refused(
        'the backup did not arrive whole, so it was not kept: ask for it again');
    final digest = resp.headers['x-archive-digest'] ?? '';
    final length = resp.contentLength ??
        int.tryParse(resp.headers['content-length'] ?? '');

    final folder = Directory(into);
    await folder.create(recursive: true);
    // What an earlier try left here unfinished. One that is still arriving,
    // for another call into this folder, was written to more lately than a
    // line may be silent, and is left alone.
    final silentSince = DateTime.now().subtract(aLineMayBeSilentFor);
    await for (final left in folder.list()) {
      if (left is File && _nameOf(left.path).startsWith(arrivingPrefix)) {
        try {
          if ((await left.lastModified()).isBefore(silentSince)) {
            await left.delete();
          }
        } catch (_) {}
      }
    }
    final file = File('${folder.path}${Platform.pathSeparator}$arrivingPrefix'
        '${DateTime.now().microsecondsSinceEpoch}.part');
    final hash = Blake3InPieces();
    var arrived = 0;
    var whole = false;
    final out = await file.open(mode: FileMode.writeOnly);
    try {
      // Each piece is on its way to the disk before the next is taken, so
      // what is held is one piece however fast the line is.
      // A line on which nothing arrives for longer than the core lets one
      // stand still is given up on.
      await for (final piece in resp.stream.timeout(aLineMayBeSilentFor)) {
        final bytes = piece is Uint8List ? piece : Uint8List.fromList(piece);
        arrived += bytes.length;
        if (length != null && arrived > length) break;
        hash.add(bytes);
        await out.writeFrom(bytes);
      }
      await out.flush();
      whole = length != null &&
          arrived == length &&
          digest.isNotEmpty &&
          hash.qb64() == digest;
    } on http.ClientException {
      // The line failed part way.
    } on TimeoutException {
      // The line went silent.
    } on IOException catch (e) {
      if (e is FileSystemException) rethrow;
      // A socket that closed part way.
    } finally {
      // Closed before it is renamed or deleted: an open file cannot be
      // either everywhere.
      await out.close();
      if (!whole) {
        try {
          await file.delete();
        } catch (_) {}
      }
    }
    // Still there: nothing else took it away while it arrived.
    if (!whole || !await file.exists()) return cutShort;
    final disposition = resp.headers['content-disposition'] ?? '';
    final name =
        RegExp(r'filename="([^"]+)"').firstMatch(disposition)?.group(1);
    return OwnersCopy._archive(file.path,
        size: arrived, name: name ?? 'backup.iab', digest: digest);
  }

  /// What begins the name of a file an owner's copy is arriving in.
  static const arrivingPrefix = '.arriving-';

  /// How long a line may be silent while an owner's copy arrives before it is
  /// given up on: a little over the two minutes the core lets one stand still.
  static Duration aLineMayBeSilentFor = const Duration(seconds: 150);

  /// How long the core may take to answer, which is while it makes the copy:
  /// a little over the thirty minutes it allows itself.
  static Duration anAnswerMayTake = const Duration(minutes: 31);

  static String _nameOf(String path) =>
      path.substring(path.lastIndexOf(Platform.pathSeparator) + 1);

  /// The text of an answer that is not an archive, read no further than a
  /// refusal is long.
  static Future<String> _aShortAnswer(Stream<List<int>> stream) async {
    final held = BytesBuilder(copy: false);
    await for (final piece in stream) {
      held.add(piece);
      if (held.length > 64 << 10) break;
    }
    return utf8.decode(held.takeBytes(), allowMalformed: true);
  }

  /// What this machine is holding for one identity you already know of.
  static Future<List<dynamic>> whatThisMachineHoldsFor(
      String identityAid) async {
    final resp = await _client
        .get(Uri.parse('$_base/receive/${Uri.encodeComponent(identityAid)}'));
    if (resp.statusCode != 200) {
      throw Exception('Could not list what is held: ${resp.body}');
    }
    final body = jsonDecode(resp.body);
    if (body is List) return body;
    return (body as Map<String, dynamic>)['archives'] as List<dynamic>? ??
        const [];
  }

  /// Everything this machine holds, for every identity.
  ///
  /// The question the person who owns the hardware actually has, and the one
  /// that could not be asked: the older route needed an identity you already
  /// knew of, so nothing could answer "what is this machine holding".
  ///
  /// Metadata only. There is no route that returns contents - the archives are
  /// sealed to keys this machine does not hold, which is the whole arrangement.
  static Future<List<HeldArchives>> whatThisMachineHolds() async {
    final resp = await _client.get(Uri.parse('$_base/held'));
    if (resp.statusCode != 200) {
      throw Exception('Could not read what this machine holds: ${resp.body}');
    }
    final body = jsonDecode(resp.body) as Map<String, dynamic>;
    return (body['held'] as List<dynamic>? ?? const [])
        .map((h) => HeldArchives.fromJson(h as Map<String, dynamic>))
        .toList();
  }

  /// What this machine has volunteered to hold for others.
  static Future<HoldingOffer> readOffer() async {
    final resp = await _client.get(Uri.parse('$_base/offer'));
    if (resp.statusCode != 200) throw Exception('Could not read the offer');
    return HoldingOffer.fromJson(jsonDecode(resp.body) as Map<String, dynamic>);
  }

  /// Volunteers this machine, or stops volunteering it.
  static Future<HoldingOffer> setOffer(HoldingOffer offer) async {
    final resp = await _client.put(
      Uri.parse('$_base/offer'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(offer.toJson()),
    );
    if (resp.statusCode != 200) {
      throw Exception(
          'Could not change what this machine offers: ${resp.body}');
    }
    return HoldingOffer.fromJson(jsonDecode(resp.body) as Map<String, dynamic>);
  }

  /// Removes everything this machine holds for one identity.
  ///
  /// The identity is NOT told by this call, and nothing else tells it either.
  /// Whoever calls this owes them that, or leaves an agent believing it has an
  /// off-site copy it no longer has.
  static Future<void> stopHoldingFor(String identityAid) async {
    final resp = await _client
        .delete(Uri.parse('$_base/held/${Uri.encodeComponent(identityAid)}'));
    if (resp.statusCode != 204 && resp.statusCode != 200) {
      throw Exception('Could not remove those archives: ${resp.body}');
    }
  }

  /// Pulls the core's own sentence out of an error body, so the reason a
  /// person is shown is the one the core actually gave rather than a status
  /// code dressed up as an explanation.
  /// The stable code in an error body, or empty.
  static String _codeOf(String body) {
    try {
      final m = jsonDecode(body);
      if (m is Map && m['code'] is String) return m['code'] as String;
    } catch (_) {}
    return '';
  }

  /// The core's reason in an error body: its details, or its headline.
  static String _reasonOf(String body) {
    try {
      final m = jsonDecode(body);
      if (m is Map) {
        final said = '${m['details'] ?? m['error'] ?? ''}';
        if (said.isNotEmpty) return said;
      }
    } catch (_) {}
    return body;
  }

  /// The details of a refusal, which say what its headline does not: how
  /// much room is needed, or when the next try is. Empty when it gave none.
  static String _detailsOf(String body) {
    try {
      final m = jsonDecode(body);
      if (m is Map && m['details'] is String) return m['details'] as String;
    } catch (_) {}
    return '';
  }

  static String _detailOf(String body) {
    try {
      final m = jsonDecode(body) as Map<String, dynamic>;
      final detail =
          (m['detail'] ?? m['error'] ?? m['message'] ?? '') as String;
      if (detail.isNotEmpty) return detail;
    } catch (_) {
      // Not JSON. Fall through to the raw body, which is still better than
      // inventing a message.
    }
    return body;
  }
}

/// The owner's copy of a backup, or why it could not be brought here.
class OwnersCopy {
  /// The file the archive arrived in, sealed so only an owner's recovery
  /// phrase opens it. Its length and digest are checked. Null when refused.
  final String? path;

  /// How many bytes it is.
  final int size;

  /// The name the core gave the file.
  final String name;

  /// Blake3-256 of the archive as the core computed it, and as it was
  /// computed again from the bytes that arrived.
  final String digest;

  /// Why the core would not hand it over, or null when it did.
  final String? refusal;

  /// The core's stable code for the refusal, or empty where it gave none.
  final String refusalCode;

  /// What the refusal's details say beyond its headline, or empty.
  final String refusalDetails;

  /// The code of a copy the Identity Agent's storage has no room to make.
  static const noRoomForACopy = 'no_room_for_a_copy';

  /// The code of a copy that is not begun yet because the last one did not
  /// finish. A person's asking is tried once.
  static const aBackupDidNotFinish = 'a_backup_did_not_finish';

  /// The code of a copy not handed over because the owners changed while it
  /// was made. Asking again brings one.
  static const theOwnersChanged = 'the_owners_changed';

  const OwnersCopy._archive(String this.path,
      {required this.size, required this.name, required this.digest})
      : refusal = null,
        refusalCode = '',
        refusalDetails = '';
  const OwnersCopy._refused(String this.refusal,
      {String code = '', String details = ''})
      : path = null,
        size = 0,
        name = '',
        digest = '',
        refusalCode = code,
        refusalDetails = details;
}

/// This Identity Agent cannot take a backup at all, and the core said why.
///
/// Distinct from a failure, because nothing was attempted and retrying changes
/// nothing. One cause is an Identity Agent with no route to its own root seed.
/// Another has a code, [nothingElseCouldOpenIt]: it writes no backup because
/// nothing but the device it runs on could open one.
class BackupImpossible implements Exception {
  final String reason;

  /// The core's stable code for why, where it gave one.
  final String? code;

  /// The code of a backup that is not written because nothing but the device
  /// writing it could open it.
  static const nothingElseCouldOpenIt = 'nothing_else_could_open_it';

  /// The code of a backup that is not written on a person's device whose
  /// root seed an earlier version was handed: its words may be 12, which
  /// open nothing this version writes. Holding the 24 words that make the
  /// seed once lets it back up again.
  static const wordsFromAnEarlierVersion = 'words_from_an_earlier_version';

  /// The code of a backup that is not written because this Identity Agent
  /// does not hold its identity's own key in the key state in force, so it
  /// cannot sign the backup as its identity, and every restore refuses a
  /// backup that is not signed.
  static const cannotSignAsTheIdentity = 'cannot_sign_as_the_identity';
  BackupImpossible(this.reason, {this.code});
  @override
  String toString() => reason;
}

/// Who holds a share of this identity's recovery, and what that choice costs.
///
/// The recovery words alone used to open a backup, so anybody holding both
/// read everything in it — offline, with their own code, and with nothing to
/// notice it. A share is one piece of a second key, held by one person or one
/// machine, and useless on its own.
class WhoHoldsYourRecovery {
  /// How many shares must come back before a backup opens. Zero with no
  /// holders means the recovery words alone, which is a real answer.
  final int needed;
  final List<ShareHolder> holders;

  /// What the agent says this choice costs, in the agent's own words.
  ///
  /// Shown verbatim and never rewritten here. Both apps ask the same question
  /// and must give the same answer, and working out what a threshold of one
  /// means is not a thing to reimplement twice.
  final String sayThis;

  WhoHoldsYourRecovery({
    required this.needed,
    required this.holders,
    this.sayThis = '',
  });

  factory WhoHoldsYourRecovery.fromJson(Map<String, dynamic> json) =>
      WhoHoldsYourRecovery(
        needed: json['needed'] ?? 0,
        holders: ((json['holders'] as List?) ?? [])
            .map((h) => ShareHolder.fromJson(h as Map<String, dynamic>))
            .toList(),
        sayThis: json['say_this'] ?? '',
      );

  Map<String, dynamic> toJson() => {
        'needed': needed,
        'holders': holders.map((h) => h.toJson()).toList(),
      };
}

/// One person or machine holding a share.
class ShareHolder {
  /// How this holder is named — its own identifier, never an email address or
  /// a phone number. A holder reachable only at a handle is one an attacker
  /// can take over, and a recovery approved through a hijacked mailbox looks
  /// exactly like a genuine one.
  final String id;

  /// 'witness' for a person, 'device' for one of the owner's own machines,
  /// 'passphrase' for something they know. For what the screen says rather
  /// than for how any of it works.
  final String kind;
  final String publicKeyB64;
  final String address;

  ShareHolder({
    required this.id,
    required this.kind,
    required this.publicKeyB64,
    this.address = '',
  });

  factory ShareHolder.fromJson(Map<String, dynamic> json) => ShareHolder(
        id: json['id'] ?? '',
        kind: json['kind'] ?? '',
        publicKeyB64: json['public_key_b64'] ?? '',
        address: json['address'] ?? '',
      );

  Map<String, dynamic> toJson() => {
        'id': id,
        'kind': kind,
        'public_key_b64': publicKeyB64,
        if (address.isNotEmpty) 'address': address,
      };
}

/// Setting up the machines somebody already has as share holders.
///
/// This lives in the app rather than in the agent, and that is not an
/// arrangement anybody chose for convenience. Asking a machine to hold a share
/// is owner-only, and THE AGENT CORE CANNOT PROVE IT IS THE OWNER: the root
/// identity's key belongs to whatever the person carries, and the core refuses
/// to sign as the root precisely so that it cannot claim an authority it does
/// not have. So the request has to be made by the thing holding that key.
///
/// The agent says which machines exist; this signs and asks each one; the
/// answers go back as the choice. Three steps, each in the place that can
/// actually do it.
class RecoveryHolderSetup {
  /// Asks every paired machine to hold a share, and records those that agreed.
  ///
  /// A machine that refuses or cannot be reached is left out rather than
  /// failing the whole thing — it is one holder fewer, which a threshold is
  /// built to survive, and refusing to set anything up because a laptop was
  /// closed would be the worse outcome by a distance. What went wrong with
  /// each one comes back so a screen can say so, because a holder silently
  /// missing from a backup is discovered during a recovery and not before.
  static Future<HolderSetupResult> enrolPairedMachines({
    required Uint8List ownerSeed,
    required String identityAid,
    int waitHours = 0,
    bool requireApproval = false,
  }) async {
    final machines = await _pairedMachines();
    final holders = <ShareHolder>[];
    final couldNotAsk = <String, String>{};

    for (final m in machines) {
      final url = (m['url'] ?? '') as String;
      final aid = (m['aid'] ?? '') as String;
      if (url.isEmpty || aid.isEmpty) {
        couldNotAsk[aid.isEmpty ? '(unnamed machine)' : aid] =
            'there is no address to reach this machine at';
        continue;
      }
      try {
        final key = await _askOneMachine(
          url: url,
          ownerSeed: ownerSeed,
          // One of the owner's OWN machines files the holding under this
          // identity's AID: it already knows whose machine it is, so an
          // identifier made to hide that would hide nothing from it. Somebody
          // else's machine is the case that needs one.
          identityAid: identityAid,
          holderId: aid,
          // The identity that machine signs as, which is the Identity Agent
          // the request is for.
          targetAid: (m['signs_as_aid'] ?? '') as String,
          waitHours: waitHours,
          requireApproval: requireApproval,
        );
        holders.add(ShareHolder(
          id: aid,
          kind: 'device',
          publicKeyB64: key,
          address: url,
        ));
      } catch (e) {
        couldNotAsk[aid] = _plainly(e);
      }
    }
    return HolderSetupResult(holders: holders, couldNotAsk: couldNotAsk);
  }

  /// Which machines are paired, read from the agent — a fact about the
  /// identity, so it is asked where the identity is, with something that proves
  /// who is asking.
  static Future<List<Map<String, dynamic>>> _pairedMachines() async {
    final resp = await TheAgentThisAppTalksTo.clientFor()
        .get(Uri.parse('${TheAgentThisAppTalksTo.origin}/api/pairing/agents'));
    if (resp.statusCode != 200) {
      throw Exception('Could not read which machines are paired.');
    }
    final decoded = jsonDecode(resp.body);
    final list = decoded is List ? decoded : (decoded['agents'] as List? ?? []);
    return list.cast<Map<String, dynamic>>();
  }

  static Future<String> _askOneMachine({
    required String url,
    required Uint8List ownerSeed,
    required String identityAid,
    required String holderId,
    String targetAid = '',
    required int waitHours,
    required bool requireApproval,
  }) async {
    const path = '/api/recovery/holdings';
    final body = utf8.encode(jsonEncode({
      'identity_aid': identityAid,
      'holder_id': holderId,
      'policy': {'wait_hours': waitHours, 'require_approval': requireApproval},
    }));

    // Not the agent's client, deliberately. This asks SOMEBODY ELSE'S machine,
    // not this identity's agent, and it carries its own owner signature below.
    // A client built for the agent would pass this through untouched anyway,
    // which would work and would say the wrong thing about what is going on.
    // The bare transport adds nothing to a request for another machine.
    final resp = await ProvingThisComputer.shared.post(
      Uri.parse('${url.replaceAll(RegExp(r'/+$'), '')}$path'),
      headers: {
        'Content-Type': 'application/json',
        // What proves the owner asked. Without it a machine across a network
        // answers 403 — correctly, because from its side the request is
        // indistinguishable from a stranger's.
        ...OwnerSignature.headers(
          method: 'POST',
          path: path,
          body: body,
          ownerSeed: ownerSeed,
          targetAid: targetAid,
        ),
      },
      body: body,
    );
    if (resp.statusCode == 403 || resp.statusCode == 401) {
      throw Exception('this machine did not accept your signature');
    }
    if (resp.statusCode != 200) {
      throw Exception('this machine did not agree to hold a share');
    }
    final key = (jsonDecode(resp.body)['public_key_b64'] ?? '') as String;
    if (key.isEmpty) {
      // Without a key there is nothing to seal a share to, and carrying on
      // would record a holder that could never take part.
      throw Exception('this machine agreed but gave no key');
    }
    return key;
  }

  /// What to show somebody, with no address, port or errno in it.
  static String _plainly(Object e) {
    final s = e.toString().replaceFirst('Exception: ', '');
    if (s.contains('SocketException') ||
        s.contains('Connection') ||
        s.contains('127.0.0.1')) {
      return 'this machine could not be reached';
    }
    return s;
  }
}

/// What came back from asking the machines somebody already has.
class HolderSetupResult {
  final List<ShareHolder> holders;

  /// Which machines are not holding a share, and why — keyed by machine.
  final Map<String, String> couldNotAsk;

  HolderSetupResult({required this.holders, required this.couldNotAsk});
}
