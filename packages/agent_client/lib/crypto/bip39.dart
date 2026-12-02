import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart';
import 'wordlist.dart';

/// Words that are not a recovery phrase: a count that is not 24, a word
/// the BIP39 list does not hold, or a checksum that does not match (a word
/// mistyped or out of place). Nothing was derived from them. It never carries
/// the words.
class NotARecoveryPhrase implements Exception {
  const NotARecoveryPhrase();

  /// The stable code the core answers the same refusal with.
  static const String code = 'not_a_recovery_phrase';

  @override
  String toString() => 'These words are not a recovery phrase: check each word and their order.';

  /// The refusal for [words]: [AnEarlierVersionsTwelveWords] where they are
  /// twelve words whose checksum matches, and this one otherwise.
  static NotARecoveryPhrase of(List<String> words) =>
      Bip39.isAnEarlierVersionsTwelveWords(words)
          ? const AnEarlierVersionsTwelveWords()
          : const NotARecoveryPhrase();
}

/// Twelve words of the BIP39 list whose checksum matches: a recovery phrase
/// as an earlier version made one. This version reads only 24 words, so
/// nothing is derived from them, and an identity founded on them is founded
/// again on 24. They are not mistyped, and the person is not told to check
/// them.
class AnEarlierVersionsTwelveWords extends NotARecoveryPhrase {
  const AnEarlierVersionsTwelveWords();

  @override
  String toString() =>
      'These are the 12 recovery words an earlier version made. This version '
      'reads only 24-word recovery phrases, so nothing is opened or signed with '
      'them here: the identity is founded again on 24 words.';
}

class Bip39 {
  /// How many words a recovery phrase has: 256 bits of entropy and 8 of
  /// checksum.
  static const int phraseWords = 24;

  /// Generates a recovery phrase: 256 bits, so 24 words.
  ///
  /// A recovery phrase is 24 words everywhere, made, held and read, and the
  /// core refuses any other length. The phrase is not a password on the
  /// identity, it IS the identity, so no other strength is made here.
  static List<String> generateMnemonic({int strength = 256}) {
    if (strength != 256) {
      throw ArgumentError.value(strength, 'strength', 'a recovery phrase is 256 bits, 24 words');
    }
    final random = Random.secure();
    final entropy = Uint8List(strength ~/ 8);
    for (int i = 0; i < entropy.length; i++) {
      entropy[i] = random.nextInt(256);
    }
    return _entropyToMnemonic(entropy);
  }

  static List<String> _entropyToMnemonic(Uint8List entropy) {
    final hash = sha256.convert(entropy);
    final checksumBits = hash.bytes[0];

    final bits = StringBuffer();
    for (final byte in entropy) {
      bits.write(byte.toRadixString(2).padLeft(8, '0'));
    }

    final checksumLength = entropy.length ~/ 4;
    final checksumStr = checksumBits.toRadixString(2).padLeft(8, '0');
    bits.write(checksumStr.substring(0, checksumLength));

    final bitString = bits.toString();
    final wordCount = bitString.length ~/ 11;

    final words = <String>[];
    for (int i = 0; i < wordCount; i++) {
      final segment = bitString.substring(i * 11, (i + 1) * 11);
      final index = int.parse(segment, radix: 2);
      words.add(bip39EnglishWords[index]);
    }

    return words;
  }

  /// The 64-byte seed a recovery phrase makes (BIP39).
  ///
  /// The phrase is checked against the word list and its checksum first, and
  /// [NotARecoveryPhrase] is thrown where it fails, before anything is derived.
  /// PBKDF2 makes a seed from any string at all, so words that are not a
  /// phrase (one mistyped, one out of place) would otherwise be taken as a
  /// valid phrase that happens to be the wrong one.
  static Uint8List mnemonicToSeed(List<String> mnemonic, {String passphrase = ''}) {
    // Exactly as the list spells them: a capital letter is a different string
    // to PBKDF2, so a phrase that only [validateMnemonic] would pass (it reads
    // the words in lower case) is put in lower case by the caller first.
    if (!validateMnemonic(mnemonic) || mnemonic.any((w) => w != w.toLowerCase())) {
      throw NotARecoveryPhrase.of(mnemonic);
    }
    final mnemonicStr = mnemonic.join(' ');
    final salt = 'mnemonic$passphrase';

    final pbkdf2 = PBKDF2KeyDerivator(HMac(SHA512Digest(), 128));
    pbkdf2.init(Pbkdf2Parameters(
      Uint8List.fromList(salt.codeUnits),
      2048,
      64,
    ));

    return pbkdf2.process(Uint8List.fromList(mnemonicStr.codeUnits));
  }

  /// True for a phrase of exactly 24 words, all from the wordlist, whose last
  /// word carries the right checksum (8 bits). Any other count is refused:
  /// BIP39 defines 12, 15, 18 and 21 too, but a recovery phrase here is 24.
  static bool validateMnemonic(List<String> words) {
    if (words.length != phraseWords) return false;
    return _checksumMatches(words);
  }

  /// True for twelve words of the list, in lower case, whose checksum (4
  /// bits) matches: what an earlier version made, and this one does not read.
  static bool isAnEarlierVersionsTwelveWords(List<String> words) =>
      words.length == 12 &&
      words.every((w) => w == w.toLowerCase()) &&
      _checksumMatches(words);

  /// Whether every word is in the list and the last carries the checksum
  /// BIP39 sets for that many words (a multiple of three, 12 to 24).
  static bool _checksumMatches(List<String> words) {
    if (words.length < 12 || words.length > 24 || words.length % 3 != 0) {
      return false;
    }
    final bits = StringBuffer();
    for (final word in words) {
      final index = bip39EnglishWords.indexOf(word.toLowerCase());
      if (index < 0) return false;
      bits.write(index.toRadixString(2).padLeft(11, '0'));
    }
    final all = bits.toString();
    final checksumLength = words.length ~/ 3; // 8 bits at 24 words, 4 at 12
    final entropyBits = all.length - checksumLength;
    final entropy = Uint8List(entropyBits ~/ 8);
    for (int i = 0; i < entropy.length; i++) {
      entropy[i] = int.parse(all.substring(i * 8, i * 8 + 8), radix: 2);
    }
    final want = sha256.convert(entropy).bytes[0].toRadixString(2).padLeft(8, '0').substring(0, checksumLength);
    return all.substring(entropyBits) == want;
  }
}
