import 'package:agent_client/services/backup_service.dart';
import 'package:test/test.dart';

// A configuration is sent back whole at every save. Where the answer named no
// parts, what is sent back names every one, never fewer.
void main() {
  const every = ['tier1', 'tier2', 'tier3'];

  test(
      'a configuration whose answer names no parts is sent back with every one',
      () {
    final read = BackupConfig.fromJson({'enabled': true});
    expect(read.defaultTiers, every);
    expect(read.toJson()['default_tiers'], every);
  });

  test('a new configuration names every part', () {
    expect(BackupConfig().toJson()['default_tiers'], every);
  });
}
