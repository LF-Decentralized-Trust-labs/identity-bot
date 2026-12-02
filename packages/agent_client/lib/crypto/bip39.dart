import 'dart:math';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart';
import 'wordlist.dart';

/// Words that are not a recovery phrase: a count that is not 12 or 24, a word
/// the BIP39 list does not hold, or a checksum that does not match (a word
/// mistyped or out of place). Nothing was derived from them. It never carries
/// the words.
class NotARecoveryPhrase implements Exception {
  const NotARecoveryPhrase();

  /// The stable code the core answers the same refusal with.
  static const String code = 'not_a_recovery_phrase';

  @override
  String toString() => 'These words are not a recovery phrase: check each word and their order.';
}

class Bip39 {
  /// Generates a recovery phrase.
  ///
  /// 256 bits by default, so 24 words: a new identity is founded on 24, and a
  /// core on a person's device refuses a founding on a held phrase of any
  /// other length. A 12-word phrase (128 bits) of an identity already founded
  /// stays valid for ever, and `strength: 128` still makes one. The phrase is
  /// not a password on the identity, it IS the identity, so only the two
  /// lengths [validateMnemonic] accepts are allowed here.
  static List<String> generateMnemonic({int strength = 256}) {
    if (strength != 128 && strength != 256) {
      throw ArgumentError.value(strength, 'strength', 'a recovery phrase is 128 or 256 bits');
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
  /// PBKDF2 makes a seed from any string at all, so twelve words that are not
  /// a phrase (one mistyped, one out of place) used to be taken as a valid
  /// phrase that happened to be the wrong one.
  static Uint8List mnemonicToSeed(List<String> mnemonic, {String passphrase = ''}) {
    // Exactly as the list spells them: a capital letter is a different string
    // to PBKDF2, so a phrase that only [validateMnemonic] would pass (it reads
    // the words in lower case) is put in lower case by the caller first.
    if (!validateMnemonic(mnemonic) || mnemonic.any((w) => w != w.toLowerCase())) {
      throw const NotARecoveryPhrase();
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

  /// True for a phrase of exactly 12 or 24 words, all from the wordlist, whose
  /// last word carries the right checksum (4 bits at 12 words, 8 at 24). Any
  /// other count is refused: BIP39 defines 15, 18 and 21 too, but no identity
  /// here was ever given one, so accepting them would only widen what a restore
  /// trusts.
  static bool validateMnemonic(List<String> words) {
    if (words.length != 12 && words.length != 24) return false;
    final bits = StringBuffer();
    for (final word in words) {
      final index = bip39EnglishWords.indexOf(word.toLowerCase());
      if (index < 0) return false;
      bits.write(index.toRadixString(2).padLeft(11, '0'));
    }
    final all = bits.toString();
    final checksumLength = words.length ~/ 3; // 4 bits at 12 words, 8 at 24
    final entropyBits = all.length - checksumLength;
    final entropy = Uint8List(entropyBits ~/ 8);
    for (int i = 0; i < entropy.length; i++) {
      entropy[i] = int.parse(all.substring(i * 8, i * 8 + 8), radix: 2);
    }
    final want = sha256.convert(entropy).bytes[0].toRadixString(2).padLeft(8, '0').substring(0, checksumLength);
    return all.substring(entropyBits) == want;
  }
}
