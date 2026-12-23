import 'dart:convert';

import 'package:http/http.dart' as http;

import 'the_agent_this_app_talks_to.dart';

/// Whom an organisation's backups are sealed to, as its Identity Agent says
/// beside its owners (`backup_keys` of `GET /api/owners/`).
class OwnersBackupKeys {
  /// The owners who cannot open the backups yet, by owner identity. Each
  /// scans a code to give their key ([OwnerBackupKeyService.askForOne]).
  final List<String> withoutAKey;

  /// What to say while the backups still open for somebody who is no longer
  /// an owner, or empty. It ends once an owner who stays has given a key.
  final String sealedToAFormerOwner;

  const OwnersBackupKeys({this.withoutAKey = const [], this.sealedToAFormerOwner = ''});

  factory OwnersBackupKeys.fromJson(Map<String, dynamic> json) => OwnersBackupKeys(
        withoutAKey: [for (final o in (json['without_a_key'] as List<dynamic>?) ?? const []) o.toString()],
        sealedToAFormerOwner: json['sealed_to_a_former_owner']?.toString() ?? '',
      );
}

/// How a code shown for an owner to scan stands.
enum BackupKeyCodeState { waiting, recorded, expired }

/// A code an owner scans to give the key that opens the organisation's
/// backups.
class BackupKeyCode {
  /// What the code holds: the address the owner's device opens. Empty when
  /// only how it stands was read.
  final String pointer;
  final String session;
  final BackupKeyCodeState state;

  /// When it stops working. Null where the Identity Agent gave no time.
  final DateTime? expires;

  /// Whose key was recorded, once one was.
  final String ownerAid;

  const BackupKeyCode({required this.session, this.pointer = '', this.state = BackupKeyCodeState.waiting, this.expires, this.ownerAid = ''});

  factory BackupKeyCode.fromJson(Map<String, dynamic> json) => BackupKeyCode(
        session: json['session']?.toString() ?? '',
        pointer: json['pointer']?.toString() ?? '',
        // A state this app does not know is one still waiting.
        state: BackupKeyCodeState.values.asNameMap()[json['state']] ?? BackupKeyCodeState.waiting,
        expires: DateTime.tryParse(json['expires']?.toString() ?? ''),
        ownerAid: json['owner_aid']?.toString() ?? '',
      );
}

/// Has an organisation's Identity Agent show a code, and reads how it stands.
/// The owner's own device does the rest when it scans the code
/// (`ScanService`): nobody at this screen approves anything.
class OwnerBackupKeyService {
  final String baseUrl;
  final http.Client _client;

  OwnerBackupKeyService({String? baseUrl, http.Client? client})
      : baseUrl = baseUrl ?? TheAgentThisAppTalksTo.origin,
        _client = client ?? TheAgentThisAppTalksTo.clientFor(baseUrl);

  /// A new code. It works once, and for ten minutes. Ask again to replace it.
  Future<BackupKeyCode> askForOne() async =>
      _read(await _client.post(Uri.parse('$baseUrl/api/owner-backup-keys/asks')), 201);

  /// How the code of [session] stands now.
  Future<BackupKeyCode> howItStands(String session) async =>
      _read(await _client.get(Uri.parse('$baseUrl/api/owner-backup-keys/asks/${Uri.encodeComponent(session)}')), 200);

  BackupKeyCode _read(http.Response response, int wanted) {
    if (response.statusCode == wanted) {
      return BackupKeyCode.fromJson(jsonDecode(response.body) as Map<String, dynamic>);
    }
    String? why;
    try {
      why = (jsonDecode(response.body) as Map<String, dynamic>)['error']?.toString();
    } catch (_) {
      // Not this Identity Agent's own answer; the status says what there is.
    }
    throw Exception(why ?? 'The code could not be read: ${response.statusCode}');
  }

  void dispose() => _client.close();
}
