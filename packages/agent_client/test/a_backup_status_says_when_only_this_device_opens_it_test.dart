import 'package:agent_client/services/backup_service.dart';
import 'package:test/test.dart';

// The core's backup status carries opens_only_on_this_device where a backup
// it writes is opened by nothing but the device it runs on. Dropped, a screen
// shows a backup as protection that a lost device takes with it.
void main() {
  test('a backup status says when only this device opens its backups', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'red',
      'opens_only_on_this_device': {
        'code': 'opens_only_on_this_device',
        'reason': 'this device\'s root seed is not recorded as the one a '
            'recovery phrase produces',
      },
    });
    expect(s.opensOnlyOnThisDevice?.code, 'opens_only_on_this_device');
    expect(s.opensOnlyOnThisDevice?.reason, contains('recovery phrase'));
  });

  test('a status that says nothing means a backup opens elsewhere', () {
    final s = BackupStatus.fromJson({'enabled': true, 'health': 'green'});
    expect(s.opensOnlyOnThisDevice, isNull);
  });
}
