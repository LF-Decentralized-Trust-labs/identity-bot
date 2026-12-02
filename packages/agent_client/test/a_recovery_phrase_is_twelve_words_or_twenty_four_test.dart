import 'package:agent_client/crypto/bip39.dart';
import 'package:agent_client/crypto/wordlist.dart';
import 'package:test/test.dart';

// BIP39's published test phrases (the Trezor vectors), so nothing here wrote them.
const twelveZeros =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const twelveSevenFs =
    'legal winner thank year wave sausage worth useful legal winner thank yellow';
const twelveEightZeros =
    'letter advice cage absurd amount doctor acoustic avoid letter advice cage above';
const twelveFFs = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong';
const twentyFourZeros =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';
const twentyFourFFs =
    'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote';

List<String> w(String s) => s.split(' ');

/// The seed of the first phrase under the passphrase TREZOR, as BIP39 publishes it.
const trezorSeedHex =
    'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04';

String hexOf(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('twelve and twenty-four words with the right checksum are phrases', () {
    for (final p in [twelveZeros, twelveSevenFs, twelveEightZeros, twelveFFs, twentyFourZeros, twentyFourFFs]) {
      expect(Bip39.validateMnemonic(w(p)), isTrue, reason: p);
    }
  });

  test('every other count is refused, whatever the words', () {
    for (final n in [0, 1, 11, 13, 15, 18, 21, 23, 25]) {
      final words = List.filled(n, 'abandon');
      expect(Bip39.validateMnemonic(words), isFalse, reason: '$n words');
    }
    // 15, 18 and 21 words with correct checksums (BIP39's all-zero vectors for
    // 160, 192 and 224 bits) are still not accepted.
    for (final entry in {15: 'address', 18: 'agent', 21: 'admit'}.entries) {
      final words = [...List.filled(entry.key - 1, 'abandon'), entry.value];
      expect(Bip39.validateMnemonic(words), isFalse, reason: '${entry.key} words');
    }
  });

  test('a wrong checksum is refused at 12 words and at 24', () {
    // The last word of each phrase carries the checksum; "abandon" is wrong here.
    expect(Bip39.validateMnemonic(w(twelveZeros.replaceFirst(RegExp(r'about$'), 'abandon'))), isFalse);
    expect(Bip39.validateMnemonic(w(twelveFFs.replaceFirst(RegExp(r'wrong$'), 'zoo'))), isFalse);
    expect(Bip39.validateMnemonic(w(twentyFourZeros.replaceFirst(RegExp(r'art$'), 'abandon'))), isFalse);
    expect(Bip39.validateMnemonic(w(twentyFourFFs.replaceFirst(RegExp(r'vote$'), 'zoo'))), isFalse);
  });

  test(
      'words that are not a recovery phrase derive nothing: no seed is made '
      'from a word outside the list, a wrong checksum, another count, or a '
      'capital letter', () {
    final notPhrases = [
      w(twelveZeros.replaceFirst('about', 'aboot')),
      List.filled(12, 'abandon'),
      w(twelveFFs).reversed.toList(),
      [...List.filled(14, 'abandon'), 'address'],
      ['Abandon', ...w(twelveZeros).skip(1)],
      <String>[],
    ];
    for (final words in notPhrases) {
      expect(() => Bip39.mnemonicToSeed(words),
          throwsA(isA<NotARecoveryPhrase>()),
          reason: '${words.length} words');
    }
    // The refusal never carries the words.
    expect(const NotARecoveryPhrase().toString(), isNot(contains('abandon')));
    expect(NotARecoveryPhrase.code, 'not_a_recovery_phrase');
    // And a phrase that is one still gives BIP39's published seed.
    expect(hexOf(Bip39.mnemonicToSeed(w(twelveZeros), passphrase: 'TREZOR')),
        trezorSeedHex);
  });

  test('a word outside the list is refused', () {
    expect(Bip39.validateMnemonic(w(twelveZeros.replaceFirst('about', 'aboot'))), isFalse);
  });

  test('a new phrase is twenty-four words by default, twelve on request, and valid', () {
    for (var i = 0; i < 20; i++) {
      final a = Bip39.generateMnemonic(strength: 128);
      expect(a.length, 12);
      expect(Bip39.validateMnemonic(a), isTrue);
      final b = Bip39.generateMnemonic();
      expect(b.length, 24);
      expect(Bip39.validateMnemonic(b), isTrue);
      expect(a.every(bip39EnglishWords.contains), isTrue);
    }
    expect(() => Bip39.generateMnemonic(strength: 160), throwsArgumentError);
    expect(() => Bip39.generateMnemonic(strength: 192), throwsArgumentError);
  });

  test('twelve words give the seed BIP39 publishes', () {
    expect(hexOf(Bip39.mnemonicToSeed(w(twelveZeros), passphrase: 'TREZOR')), trezorSeedHex);
  });
}
