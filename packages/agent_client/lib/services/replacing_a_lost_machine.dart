import 'dart:convert';

import 'package:http/http.dart' as http;

import 'core_service.dart' show CeremonyInvitee, OwnerCeremony;

/// An organisation's machine was lost, or taken, with no backup to restore it
/// from: an owner replaces it with a machine waiting to be owned. The owner's
/// device asks its own Identity Agent, which checks the waiting machine's
/// attestation, reads the organisation's log as it keeps it and as the log's
/// witnesses hold it, and asks the waiting machine as the owner identity the
/// log names. The waiting machine then runs the owners' ceremony: nothing
/// changes until owners who meet the organisation's threshold have signed a
/// rotation that names the waiting machine's key, which signs last.
/// (identity-agent-core, `an_owners_device_asks_a_machine_to_replace_a_lost_one.go`.)

/// Why an owner's device could not start a replacement.
enum MachineReplacementRefusal {
  /// This device keeps no log of the organisation, or the log names no owner
  /// identity it holds.
  notAnOwner,

  /// The waiting machine did not prove it is sealed hardware running software
  /// this owner accepts.
  attestationRefused,

  /// Whether the waiting machine's proof is genuine cannot be checked yet:
  /// ask again later.
  proofNotCheckableYet,

  /// The waiting machine could not be reached, or did not answer as one.
  machineUnreachable,

  /// Anything else, said in [MachineReplacementRefused.details].
  other,
}

/// An owner's device, or the waiting machine, would not start a replacement.
class MachineReplacementRefused implements Exception {
  MachineReplacementRefused(this.statusCode, this.code, this.title, this.details);
  final int statusCode;

  /// The machine-readable code, where the answer carried one.
  final String code;
  final String title;
  final String details;

  MachineReplacementRefusal get reason {
    if (code == 'not_an_owner') return MachineReplacementRefusal.notAnOwner;
    if (code == 'attestation_refused') {
      return MachineReplacementRefusal.attestationRefused;
    }
    if (statusCode == 503) return MachineReplacementRefusal.proofNotCheckableYet;
    if (statusCode == 502) return MachineReplacementRefusal.machineUnreachable;
    return MachineReplacementRefusal.other;
  }

  @override
  String toString() => details.isEmpty ? title : '$title: $details';
}

/// A replacement under way on the waiting machine: the owners' ceremony it
/// started, with one invite per owner the organisation's log names.
class AMachineReplacementStarted {
  const AMachineReplacementStarted(
      {required this.ceremony, required this.note, required this.ownerAid});

  final OwnerCeremony ceremony;

  /// What the waiting machine says happens next, for the screen.
  final String note;

  /// The owner identity this device asked as: the one the organisation's log
  /// names that this device holds.
  final String ownerAid;

  /// This device's own invite, which it accepts as [ownerAid]; null where the
  /// ceremony names none for it.
  CeremonyInvitee? get mine {
    for (final i in ceremony.invited) {
      if (i.ownerAid == ownerAid) return i;
    }
    return null;
  }

  /// Every other owner's invite, for each of them to accept on their own
  /// device.
  List<CeremonyInvitee> get theOtherOwners =>
      [for (final i in ceremony.invited) if (i.ownerAid != ownerAid) i];
}

/// Asks this device's own Identity Agent, at [baseUrl], to have the waiting
/// machine at [boxUrl] take the place of [organisation]'s lost machine.
/// [adoptionCode] is the claim code the waiting machine showed, or was set up
/// with; [acceptedMeasurements] is software, as hex, this owner accepts for
/// this replacement only.
Future<AMachineReplacementStarted> askToReplaceALostMachine(
  http.Client client,
  String baseUrl, {
  required String organisation,
  required Uri boxUrl,
  required String adoptionCode,
  List<String> acceptedMeasurements = const [],
}) async {
  final res = await client.post(
    Uri.parse(
        '$baseUrl/api/organisations/${Uri.encodeComponent(organisation)}/replace-machine'),
    headers: const {'Content-Type': 'application/json'},
    body: jsonEncode({
      'box_url': boxUrl.toString(),
      'adoption_code': adoptionCode,
      if (acceptedMeasurements.isNotEmpty)
        'accepted_measurements': acceptedMeasurements,
    }),
  );
  Map<String, dynamic> body;
  try {
    body = Map<String, dynamic>.from(jsonDecode(res.body) as Map);
  } catch (_) {
    body = const {};
  }
  if (res.statusCode != 200 || body['ceremony'] is! Map) {
    throw MachineReplacementRefused(
        res.statusCode,
        '${body['code'] ?? ''}',
        '${body['error'] ?? 'The replacement was not started'}',
        '${body['details'] ?? (body.isEmpty ? res.body.trim() : '')}');
  }
  return AMachineReplacementStarted(
    ceremony: OwnerCeremony.fromJson(
        Map<String, dynamic>.from(body['ceremony'] as Map)),
    note: '${body['note'] ?? ''}',
    ownerAid: '${body['owner_aid'] ?? ''}',
  );
}
