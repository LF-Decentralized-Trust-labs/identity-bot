import 'package:agent_client/services/backup_service.dart';
import 'package:test/test.dart';

// The core's backup status says "not backed up", with a code and the reason,
// where it writes no backup because nothing but the device it runs on could
// open one. On an Identity Agent with owners it says whether an owner's device
// has opened a backup, and never that the machine verified one itself.
// Dropped, a screen shows protection that is not there.
void main() {
  test('a status says when no backup is written, and why', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'red',
      'not_backed_up': {
        'code': 'nothing_else_could_open_it',
        'reason': 'this Identity Agent has no owner whose key a backup could '
            'be sealed to, and it is not a person\'s device whose root seed '
            'makes its identity\'s key',
      },
    });
    expect(s.notBackedUp?.code, 'nothing_else_could_open_it');
    expect(s.notBackedUp?.reason, contains('root seed'));
    expect(s.ownersCheck, isNull);
    expect(s.verifiedByAnOwner, isFalse);
  });

  test(
      'a status says when no backup is written because the seed came to an '
      'earlier version', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'red',
      'not_backed_up': {
        'code': BackupImpossible.wordsFromAnEarlierVersion,
        'reason': 'this identity\'s root seed was given to this Identity '
            'Agent by an earlier version, which made 12-word recovery phrases',
      },
    });
    expect(s.notBackedUp?.code, 'words_from_an_earlier_version');
    expect(s.notBackedUp?.reason, contains('12-word'));
    expect(s.verifiedByAnOwner, isFalse);
  });

  test(
      'a status says when no backup is written because it could not be '
      'signed as its identity', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'red',
      'not_backed_up': {
        'code': BackupImpossible.cannotSignAsTheIdentity,
        'reason': 'this Identity Agent does not hold its identity\'s own key '
            'in the key state in force, so it cannot sign a backup as its '
            'identity',
      },
    });
    expect(s.notBackedUp?.code, 'cannot_sign_as_the_identity');
    expect(s.notBackedUp?.reason, contains('cannot sign a backup'));
    expect(s.verifiedByAnOwner, isFalse);
  });

  test('a status that says nothing of it means backups are written', () {
    final s = BackupStatus.fromJson({'enabled': true, 'health': 'green'});
    expect(s.notBackedUp, isNull);
    expect(s.ownersCheck, isNull);
  });

  test('an owned machine says written, not yet opened by an owner', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'yellow',
      'last_backup_at': '2026-12-01T10:00:00Z',
      'owners_check': {'state': 'written_not_yet_opened_by_an_owner'},
    });
    expect(s.ownersCheck?.state, 'written_not_yet_opened_by_an_owner');
    expect(s.ownersCheck?.at, isNull);
    expect(s.verifiedByAnOwner, isFalse);
    expect(s.lastVerifiedAt, isNull);
    expect(s.verifiedBy, isNull);
  });

  test('an owned machine says verified by an owner, and when', () {
    final s = BackupStatus.fromJson({
      'enabled': true,
      'health': 'green',
      'last_backup_at': '2026-12-01T10:00:00Z',
      'last_verified_at': '2026-12-01T11:00:00Z',
      'verified_by': 'an-owners-device',
      'owners_check': {
        'state': 'verified_by_an_owner',
        'at': '2026-12-01T11:00:00Z'
      },
    });
    expect(s.verifiedByAnOwner, isTrue);
    expect(s.ownersCheck?.at, '2026-12-01T11:00:00Z');
    expect(s.verifiedBy, 'an-owners-device');
  });
}
