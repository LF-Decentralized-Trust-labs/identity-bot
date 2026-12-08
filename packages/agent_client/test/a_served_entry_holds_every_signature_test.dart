import 'package:agent_client/services/the_key_state_this_device_reads.dart';
import 'package:test/test.dart';

/// The list served beside a key log has one entry per event. An event several
/// keys signed (an organisation's rotation by its owners) is served as one
/// counted group of controller signatures, and every one is read back, as the
/// core reads it (drivers.SignaturesOfAnEntry).
void main() {
  final a = 'AA${'A' * 86}';
  final b = 'AB${'A' * 86}';
  final c = '2AACAA${'A' * 86}';

  test('a lone signature is itself', () {
    expect(signaturesOfAnEntry(a), [a]);
  });

  test('a counted group is every signature in it', () {
    expect(signaturesOfAnEntry('-AAC$a$b'), [a, b]);
    expect(signaturesOfAnEntry('-AAD$a$b$c'), [a, b, c]);
  });

  test('a group that does not read whole is not split', () {
    final broken = '-AAC$a${b}x';
    expect(signaturesOfAnEntry(broken), [broken]);
    expect(signaturesOfAnEntry('-AAD$a$b'), ['-AAD$a$b']);
  });

  test('an empty entry holds nothing', () {
    expect(signaturesOfAnEntry(''), isEmpty);
  });
}
