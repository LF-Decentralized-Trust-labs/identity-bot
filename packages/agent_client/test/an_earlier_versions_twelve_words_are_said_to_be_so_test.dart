import 'package:agent_client/crypto/bip39.dart';
import 'package:test/test.dart';

// Twelve words of the list whose checksum matches are the recovery phrase an
// earlier version made. This version reads only 24, so nothing is derived
// from them, and the person is told that, not that a word is mistyped.
void main() {
  const twelve =
      'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

  test('twelve valid words are an earlier version\'s, and derive nothing', () {
    expect(() => Bip39.mnemonicToSeed(twelve.split(' ')),
        throwsA(isA<AnEarlierVersionsTwelveWords>()));
    expect(const AnEarlierVersionsTwelveWords().toString(),
        allOf(contains('12'), contains('24'), isNot(contains('check each word'))));
    // Still a refusal of words that are not a recovery phrase here.
    expect(const AnEarlierVersionsTwelveWords(), isA<NotARecoveryPhrase>());
  });

  test('twelve words whose checksum does not match are not a phrase at all', () {
    final wrong = twelve.replaceFirst('about', 'abandon').split(' ');
    expect(Bip39.isAnEarlierVersionsTwelveWords(wrong), isFalse);
    expect(
        () => Bip39.mnemonicToSeed(wrong),
        throwsA(isA<NotARecoveryPhrase>().having(
            (e) => e is AnEarlierVersionsTwelveWords, 'an earlier version\'s', isFalse)));
    expect(NotARecoveryPhrase.of(wrong).toString(), contains('check each word'));
  });

  test('twenty-four words are not taken for twelve', () {
    final phrase = [...List.filled(23, 'abandon'), 'art'];
    expect(Bip39.isAnEarlierVersionsTwelveWords(phrase), isFalse);
    expect(Bip39.mnemonicToSeed(phrase), hasLength(64));
  });
}
