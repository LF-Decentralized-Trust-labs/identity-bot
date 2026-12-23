import 'dart:convert';

import 'package:agent_client/services/an_owner_gives_their_backup_key.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:agent_client/services/scan_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

void main() {
  test('a code is asked for, and read until an owner has given their key', () async {
    final asked = <String>[];
    final service = OwnerBackupKeyService(
        baseUrl: 'http://organisation.example',
        client: MockClient((r) async {
          asked.add('${r.method} ${r.url.path}');
          return r.method == 'POST'
              ? http.Response(
                  jsonEncode({'pointer': 'https://o.example/i/ab', 'session': 'ab', 'expires': '2026-12-22T10:10:00Z', 'state': 'waiting'}), 201)
              : http.Response(jsonEncode({'session': 'ab', 'expires': '2026-12-22T10:10:00Z', 'state': 'recorded', 'owner_aid': 'EOwner'}), 200);
        }));
    final code = await service.askForOne();
    expect(code.pointer, 'https://o.example/i/ab');
    expect(code.state, BackupKeyCodeState.waiting);
    expect(code.expires, DateTime.utc(2026, 12, 22, 10, 10));
    final after = await service.howItStands(code.session);
    expect(after.state, BackupKeyCodeState.recorded);
    expect(after.ownerAid, 'EOwner');
    expect(asked, ['POST /api/owner-backup-keys/asks', 'GET /api/owner-backup-keys/asks/ab']);
  });

  test('why there is no code is said in the words of the Identity Agent', () {
    final service = OwnerBackupKeyService(
        baseUrl: 'http://organisation.example',
        client: MockClient((_) async => http.Response(jsonEncode({'error': 'it has no public address'}), 409)));
    expect(service.askForOne(), throwsA(predicate((e) => '$e'.contains('it has no public address'))));
  });

  test('the owners say who cannot open the backups, and an older Identity Agent says nothing', () {
    final said = IdentityOwners.fromJson({
      'aid': 'EOrganisation',
      'owners': ['EA', 'EB'],
      'backup_keys': {
        'without_a_key': ['EB'],
        'sealed_to_a_former_owner': 'backups are still sealed to a key of somebody who is no longer an owner'
      },
    });
    expect(said.backupKeys!.withoutAKey, ['EB']);
    expect(said.backupKeys!.sealedToAFormerOwner, contains('no longer an owner'));
    expect(IdentityOwners.fromJson({'aid': 'E', 'owners': []}).backupKeys, isNull);
    expect(IdentityOwners.fromJson({'aid': 'E', 'owners': [], 'backup_keys': null}).backupKeys, isNull);
  });

  test('both previews say when the person is asked to approve nothing, and only then', () {
    const yes = {'t': 11, 'action': 'give_backup_key', 'no_approval': true};
    expect(ScanDecodeResult.fromJson(yes).noApproval, isTrue);
    expect(ScanPreview.fromJson(yes).noApproval, isTrue);
    for (final not in [
      {'t': 1, 'action': 'login'},
      {'t': 1, 'action': 'login', 'no_approval': 'true'},
    ]) {
      expect(ScanDecodeResult.fromJson(not).noApproval, isFalse);
      expect(ScanPreview.fromJson(not).noApproval, isFalse);
    }
  });
}
