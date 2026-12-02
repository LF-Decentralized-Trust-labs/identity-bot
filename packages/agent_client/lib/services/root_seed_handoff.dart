import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../config/agent_config.dart';
import '../crypto/bip39.dart';
import 'the_owner_at_this_computer.dart';

/// The core refused to hold this person's root seed on this device (HTTP 412,
/// code `root_seed_refused`):
/// its secure hardware cannot protect the seed, and a production build will not
/// write one it cannot. Thrown by [RootSeedHandoff.register] and by every call
/// that can be answered with the refusal (founding, minting the identity that
/// owns a machine, adopting a machine), through [RootSeedRefused.throwIfRefused],
/// and never swallowed, because carrying on would leave the core to keep a seed
/// of its own unprotected, which is the thing refused. [message] is the core's
/// reason, in words to show the person.
class RootSeedRefused implements Exception {
  RootSeedRefused(this.message);
  final String message;
  @override
  String toString() => message;

  /// The machine-readable code the core puts in every root-seed refusal.
  static const code = 'root_seed_refused';

  /// Throws [RootSeedRefused] when [response] is the core's root-seed refusal,
  /// and does nothing for any other answer. It keys on the body's `code`, not
  /// on the status: 412 is also a rotation-required recovery, a front-end arm
  /// and a guardianship refusal, and none of those is this. The reason is the
  /// core's headline and its details together, so the person is given both.
  static void throwIfRefused(http.Response response) {
    if (!isRefusal(response)) return;
    throw RootSeedRefused(RootSeedHandoff._reasonIn(response.body));
  }

  /// Whether [response] carries the root-seed refusal code.
  static bool isRefusal(http.Response response) {
    try {
      final j = jsonDecode(response.body);
      return j is Map && j['code'] == code;
    } catch (_) {
      return false;
    }
  }
}

/// The core did not take the seed, for a reason other than the root-seed
/// refusal: a different seed is already established on it (409), a stored seed
/// could not be read, or the core could not be reached. Thrown by
/// [RootSeedHandoff.register] and never swallowed. An identity founded after a
/// handoff that failed has keys from the recovery phrase and a core whose root
/// seed is some other one, so the phrase does not open that device's backups
/// on any other device. [statusCode] is the core's status, or null when no
/// answer came; [message] is its reason, in its own words.
class RootSeedNotEstablished implements Exception {
  RootSeedNotEstablished(this.message, {this.statusCode, this.code});
  final String message;
  final int? statusCode;

  /// The core's stable code for why, where it gave one:
  /// [aDifferentSeedIsEstablished], [notOnThisKindOfDevice],
  /// [theWordsHeldDoNotMakeThisSeed].
  final String? code;

  /// The core holds recovery words (a front end puts them there until its
  /// person has confirmed they are written down), and the seed it was handed
  /// is not the one those words make. Nothing was stored: an identity founded
  /// on it could not be recovered with the words its person was shown.
  static const theWordsHeldDoNotMakeThisSeed =
      'the_words_held_do_not_make_this_seed';

  /// Another root seed is stored on this device, and a person's seed is never
  /// replaced: the device's Identity Agent data is reset to found on it, or
  /// the identity is recovered with the phrase that seed came from.
  static const aDifferentSeedIsEstablished =
      'a_different_root_seed_is_established';

  /// The core was not started as a person's device, so it takes no person's
  /// root seed: a machine that waits to be owned keeps the seed it made, and
  /// a front end only holds none.
  static const notOnThisKindOfDevice = 'not_on_this_kind_of_device';
  @override
  String toString() => message;
}

/// One root of trust: the mnemonic. The client generates and holds the phrase;
/// the local core derives every HD key (pairwise contacts, login relationships,
/// asset signing, audit signing, the credential vault) from a root seed. This
/// handoff makes those the SAME root: after identity creation or recovery, the
/// standard BIP39 seed of the phrase is posted once to the local core's
/// keystore, so the phrase alone recovers everything on any platform. The
/// handoff gives the core the 64-byte seed the words produce, and the core
/// refuses to replace an established different seed (409). The handoff comes
/// before the founding: the core records an identity only where the root seed
/// it holds makes that identity's key.
class RootSeedHandoff {
  /// Whether a core URL is this device's own.
  ///
  /// Deliberately strict: anything that is not plainly a loopback address is
  /// treated as remote. Being wrong in that direction costs a refused handoff
  /// and a log line; being wrong the other way puts the user's root key on
  /// somebody else's machine.
  static bool isLocalCore(String url) {
    final uri = Uri.tryParse(url);
    if (uri == null) return false;
    final host = uri.host.toLowerCase();
    return host == 'localhost' ||
        host == '127.0.0.1' ||
        host == '::1' ||
        host == '[::1]';
  }

  /// Posts the mnemonic-derived seed to the local core. Returns true when the
  /// seed is established (stored now or already identical).
  ///
  /// Anything else is thrown, with the core's reason, and the caller must not
  /// go on to found or finish an identity:
  ///   - [RootSeedRefused] is the core saying this device cannot protect the
  ///     seed;
  ///   - [RootSeedNotEstablished] is every other answer that is not a success
  ///     (a different seed already established, a stored seed that could not
  ///     be read), and a core that could not be reached.
  ///
  /// It returns false, having sent nothing, only where the core is not on this
  /// device: a front end for an Identity Agent kept elsewhere has no seed to
  /// hand over, and that is not a failure.
  static Future<bool> register(
    List<String> mnemonic, {
    String? baseUrl,
    http.Client? client,
  }) async {
    final seed = Bip39.mnemonicToSeed(mnemonic);
    try {
      return await registerSeed(seed, baseUrl: baseUrl, client: client);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// [register] for a caller that holds the phrase's 64-byte BIP39 seed and
  /// not its words. The same answers, and the same errors. [seed] is the
  /// caller's to wipe.
  static Future<bool> registerSeed(
    Uint8List seed, {
    String? baseUrl,
    http.Client? client,
  }) async {
    // THIS COMPUTER, deliberately. A handoff gives the seed to the core beside
    // you; sending it to an Identity Agent elsewhere would put a root seed on a machine
    // that is not meant to hold one — and a controller has no root seed to hand
    // over in the first place.
    final url = baseUrl ?? AgentConfig.coreBaseUrl;

    // A LOCAL core only. This posts the root seed itself, which is correct when
    // the core is on this device — same machine, same trust boundary — and
    // catastrophic when it is not: the seed derives every key the identity will
    // ever have, and sending it to hardware somebody else operates cannot be
    // undone by unpairing or by deleting the instance.
    //
    // An Identity Agent on another machine is founded instead, through
    // /api/pairing/adopt: the machine derives its own keys and founds its own
    // root, a pairwise owner identity of this device anchors that founding in
    // its own key log, and the root seed never moves.
    if (!isLocalCore(url)) {
      debugPrint('[RootSeedHandoff] refusing to send the root seed to a remote '
          'core at $url — an Identity Agent on another machine is founded '
          'with its own keys and an anchoring owner identity, never given the seed');
      return false;
    }

    final c = ProvingThisComputer.over(client);
    try {
      final body = jsonEncode({'seed_b64': base64Encode(seed)});
      final resp = await c
          .post(
            Uri.parse('$url/api/keystore/root-seed'),
            headers: {'Content-Type': 'application/json'},
            body: body,
          )
          .timeout(const Duration(seconds: 10));
      if (resp.statusCode == 200 || resp.statusCode == 201) {
        debugPrint('[RootSeedHandoff] root seed established with local core');
        return true;
      }
      debugPrint(
          '[RootSeedHandoff] core refused seed handoff (${resp.statusCode}): ${resp.body}');
      RootSeedRefused.throwIfRefused(resp);
      throw RootSeedNotEstablished(_whyNotEstablished(resp),
          statusCode: resp.statusCode, code: _codeIn(resp.body));
    } on RootSeedRefused {
      rethrow;
    } on RootSeedNotEstablished {
      rethrow;
    } catch (e) {
      debugPrint('[RootSeedHandoff] seed handoff failed: $e');
      throw RootSeedNotEstablished(
          'the Identity Agent on this device could not be given the root '
          'seed: $e');
    } finally {
      if (client == null) c.close();
    }
  }

  @visibleForTesting
  static String reasonIn(String body) => _reasonIn(body);

  /// The core's own reason for an answer that is not a success, or its status
  /// where it gave none.
  static String _whyNotEstablished(http.Response resp) {
    try {
      final j = jsonDecode(resp.body);
      if (j is Map && j['error'] is String && (j['error'] as String).isNotEmpty) {
        final said = j['error'] as String;
        final detail = j['details'];
        return detail is String && detail.isNotEmpty ? '$said: $detail' : said;
      }
    } catch (_) {}
    return 'the Identity Agent on this device did not take the root seed '
        '(${resp.statusCode})';
  }

  /// The stable code in an answer, or null.
  static String? _codeIn(String body) {
    try {
      final j = jsonDecode(body);
      if (j is Map && j['code'] is String && (j['code'] as String).isNotEmpty) {
        return j['code'] as String;
      }
    } catch (_) {}
    return null;
  }

  static String _reasonIn(String body) {
    try {
      final j = jsonDecode(body);
      if (j is Map && j['error'] is String && (j['error'] as String).isNotEmpty) {
        final said = j['error'] as String;
        final detail = j['details'];
        return detail is String && detail.isNotEmpty ? '$said: $detail' : said;
      }
    } catch (_) {}
    return 'this device cannot protect your identity\'s root key, so none was stored';
  }
}
