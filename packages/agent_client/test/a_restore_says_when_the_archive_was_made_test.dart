import 'package:agent_client/services/recovery_service.dart';
import 'package:test/test.dart';

// The core reads archive_created_at from inside the archive once it has been
// proved authentic, and puts it in both the verify answer and the session; it
// also puts warnings in both. A screen needs the date to show what the restore
// would put back, and the warnings to tell the person before they go on.
void main() {
  test('a verify answer says when the archive was made', () {
    final r = RecoveryVerifyResult.fromJson({
      'valid': true,
      'section_count': 3,
      'archive_created_at': '2026-05-01T09:00:00Z',
    });
    expect(r.archiveCreatedAt, '2026-05-01T09:00:00Z');
  });

  test('a verify answer that says nothing was made at no readable time', () {
    final r = RecoveryVerifyResult.fromJson({'valid': true});
    expect(r.archiveCreatedAt, '');
  });

  test('a verify answer carries the warnings to tell the person', () {
    final r = RecoveryVerifyResult.fromJson({
      'valid': true,
      'warnings': ['older than the last one this device has seen'],
    });
    expect(
        r.warnings, ['older than the last one this device has seen']);
  });

  test('a verify answer with no warnings carries none', () {
    expect(RecoveryVerifyResult.fromJson({'valid': true}).warnings, isEmpty);
  });

  test('a recovery session says when the archive was made', () {
    final s = RecoverySession.fromJson({
      'id': 'r1',
      'state': 'verified',
      'archive_created_at': '2026-05-01T09:00:00Z',
    });
    expect(s.archiveCreatedAt, '2026-05-01T09:00:00Z');
  });

  test('a session that says nothing was made at no readable time', () {
    expect(RecoverySession.fromJson({'id': 'r1'}).archiveCreatedAt, '');
  });
}
