import 'package:agent_client/services/backup_service.dart';
import 'package:test/test.dart';

// The core's backup status carries set_again_after_restore: what a restore
// onto this machine left out and it still lacks, said so a screen can ask the
// owner for each. Dropping it left a restore that quietly un-set parts of the
// backup looking like one that set everything back up.
void main() {
  test('a backup status says what a restore left out', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'green',
      'set_again_after_restore': ['passphrase', 'holder:EDward'],
    });
    expect(s.setAgainAfterRestore, ['passphrase', 'holder:EDward']);
  });

  test('a status that says nothing means nothing is missing', () {
    final s = BackupStatus.fromJson({'enabled': true, 'health': 'green'});
    expect(s.setAgainAfterRestore, isEmpty);
  });
}
