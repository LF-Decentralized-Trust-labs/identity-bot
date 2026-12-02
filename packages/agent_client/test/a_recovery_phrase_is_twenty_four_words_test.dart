import 'package:agent_client/crypto/bip39.dart';
import 'package:agent_client/crypto/wordlist.dart';
import 'package:test/test.dart';

// BIP39's published test phrases (the Trezor vectors), so nothing here wrote them.
const twelveZeros =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const twelveFFs = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong';
const twentyFourZeros =
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';
const twentyFourSevenFs =
    'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title';
const twentyFourEightZeros =
    'letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless';
const twentyFourFFs =
    'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote';

List<String> w(String s) => s.split(' ');

/// The seed of the all-zero 24-word phrase under the passphrase TREZOR, as
/// BIP39 publishes it.
const trezorSeedHex =
    'bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8';

String hexOf(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('twenty-four words with the right checksum are a phrase', () {
    for (final p in [twentyFourZeros, twentyFourSevenFs, twentyFourEightZeros, twentyFourFFs]) {
      expect(Bip39.validateMnemonic(w(p)), isTrue, reason: p);
    }
  });

  test('twelve words are not a recovery phrase, though BIP39 defines them', () {
    for (final p in [twelveZeros, twelveFFs]) {
      expect(Bip39.validateMnemonic(w(p)), isFalse, reason: p);
      expect(() => Bip39.mnemonicToSeed(w(p)), throwsA(isA<NotARecoveryPhrase>()), reason: p);
    }
  });

  test('every other count is refused, whatever the words', () {
    for (final n in [0, 1, 11, 12, 13, 15, 18, 21, 23, 25]) {
      final words = List.filled(n, 'abandon');
      expect(Bip39.validateMnemonic(words), isFalse, reason: '$n words');
    }
    // 12, 15, 18 and 21 words with correct checksums (BIP39's all-zero
    // vectors for 128, 160, 192 and 224 bits) are still not accepted.
    for (final entry in {12: 'about', 15: 'address', 18: 'agent', 21: 'admit'}.entries) {
      final words = [...List.filled(entry.key - 1, 'abandon'), entry.value];
      expect(Bip39.validateMnemonic(words), isFalse, reason: '${entry.key} words');
    }
  });

  test('a wrong checksum is refused', () {
    // The last word of each phrase carries the checksum; "abandon" is wrong here.
    expect(Bip39.validateMnemonic(w(twentyFourZeros.replaceFirst(RegExp(r'art$'), 'abandon'))), isFalse);
    expect(Bip39.validateMnemonic(w(twentyFourFFs.replaceFirst(RegExp(r'vote$'), 'zoo'))), isFalse);
  });

  test(
      'words that are not a recovery phrase derive nothing: no seed is made '
      'from a word outside the list, a wrong checksum, another count, or a '
      'capital letter', () {
    final notPhrases = [
      w(twentyFourZeros.replaceFirst(RegExp(r'art$'), 'arrt')),
      List.filled(24, 'abandon'),
      w(twentyFourFFs).reversed.toList(),
      w(twelveZeros),
      [...List.filled(14, 'abandon'), 'address'],
      ['Abandon', ...w(twentyFourZeros).skip(1)],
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
  });

  test('a word outside the list is refused', () {
    expect(Bip39.validateMnemonic(w(twentyFourZeros.replaceFirst(RegExp(r'art$'), 'arrt'))), isFalse);
  });

  test('a new phrase is twenty-four words, valid, and no other strength is made', () {
    for (var i = 0; i < 20; i++) {
      final a = Bip39.generateMnemonic();
      expect(a.length, 24);
      expect(Bip39.validateMnemonic(a), isTrue);
      expect(a.every(bip39EnglishWords.contains), isTrue);
    }
    for (final bits in [128, 160, 192, 224]) {
      expect(() => Bip39.generateMnemonic(strength: bits), throwsArgumentError, reason: '$bits bits');
    }
  });

  test('twenty-four words give the seed BIP39 publishes', () {
    expect(hexOf(Bip39.mnemonicToSeed(w(twentyFourZeros), passphrase: 'TREZOR')), trezorSeedHex);
  });
}
