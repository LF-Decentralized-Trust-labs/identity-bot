import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;

/// Proving you are the owner of an agent you are not sitting at.
///
/// An agent cannot tell who you are from the connection. On hardware you rent,
/// the owner is remote by definition, so "this request came from the machine
/// the agent runs on" is never true for the person who actually owns it. The
/// agent accepts a signature instead, and this is the client half of that.
///
/// The bytes signed here have to match `canonicalRequestString` in the agent
/// exactly. Two implementations of one construction in two languages, released
/// separately — so a golden vector pins them together. Without it, a difference
/// of one newline rejects every request and nothing says why.
class OwnerSignature {
  /// Version prefix of the canonical string. Changing it is a wire change.
  static const version = 'IA-REQ-V2';

  /// Header carrying the signature.
  static const sigHeader = 'X-IA-Owner-Sig';

  /// Header carrying the timestamp that was signed.
  static const timestampHeader = 'X-IA-Owner-Timestamp';

  /// Header carrying the post-quantum signature of an owner at stage two: an
  /// ML-DSA-65 signature over the same bytes as [sigHeader], indexed at place 1.
  /// Sent only when the owner's key list holds a post-quantum key.
  static const postQuantumSigHeader = 'X-IA-Owner-Sig-PQ';

  /// Header naming which owner key signed, when the caller knows it.
  static const aidHeader = 'X-IA-Owner-AID';

  /// Header naming the Identity Agent the request is for. It is inside the
  /// signature, and any other Identity Agent refuses the request.
  static const forHeader = 'X-IA-Owner-For';

  /// Header carrying the body's digest: the same Blake3 qb64 value the signed
  /// string already contains. Sent so the agent can check the signature BEFORE it
  /// reads any of the body, instead of having to read the body to learn what the
  /// signature covers. The signed string does not change.
  ///
  /// An agent that predates it ignores it. It becomes REQUIRED in a later
  /// version: a request without it is then refused, so every client sends it now.
  static const bodyDigestHeader = 'X-IA-Body-Digest';

  /// The exact text the owner signs: the Identity Agent it is for, method,
  /// path, timestamp, and a digest of the body.
  ///
  /// Every part is load-bearing. Without the Identity Agent named, a request
  /// captured on its way to one could be presented to another the same owner
  /// key administers. Without the method and path a captured
  /// signature could be pointed at a different endpoint; without the body
  /// digest it could be reused with different contents; without the timestamp
  /// it would be valid forever.
  static String canonicalString({
    String target = '',
    required String method,
    required String path,
    required String timestamp,
    required List<int> body,
  }) =>
      canonicalStringOver(
        target: target,
        method: method,
        path: path,
        timestamp: timestamp,
        bodyDigest: blake3QB64(body),
      );

  /// [canonicalString] from the body's digest, which is what the agent builds it
  /// from when the request carries [bodyDigestHeader].
  static String canonicalStringOver({
    String target = '',
    required String method,
    required String path,
    required String timestamp,
    required String bodyDigest,
  }) {
    return [
      version,
      target,
      method.toUpperCase(),
      path,
      timestamp,
      bodyDigest,
    ].join('\n');
  }

  /// Signs a request and returns the headers to send with it.
  ///
  /// The timestamp is generated here rather than taken from the caller,
  /// because it is part of what gets signed and a caller that produced a
  /// different one would sign something the agent never sees.
  static Map<String, String> headers({
    required String method,
    required String path,
    required List<int> body,
    required Uint8List ownerSeed,
    String? ownerAid,
    String targetAid = '',
    DateTime? now,
  }) {
    final timestamp = rfc3339Seconds(now ?? DateTime.now().toUtc());
    // Hashed once: it is both inside the signed string and sent as the header.
    final bodyDigest = blake3QB64(body);
    final message = canonicalStringOver(
      target: targetAid,
      method: method,
      path: path,
      timestamp: timestamp,
      bodyDigest: bodyDigest,
    );

    final privateKey = ed.newKeyFromSeed(ownerSeed);
    final List<int> signature;
    try {
      signature = ed.sign(privateKey, Uint8List.fromList(utf8.encode(message)));
    } finally {
      privateKey.bytes.fillRange(0, privateKey.bytes.length, 0);
    }

    return {
      sigHeader: sigQB64(Uint8List.fromList(signature)),
      timestampHeader: timestamp,
      bodyDigestHeader: bodyDigest,
      if (ownerAid != null && ownerAid.isNotEmpty) aidHeader: ownerAid,
      if (targetAid.isNotEmpty) forHeader: targetAid,
    };
  }

  /// RFC3339 in UTC at second precision. The agent parses exactly this shape,
  /// and Dart's own `toIso8601String` emits milliseconds, which would not
  /// round-trip.
  static String rfc3339Seconds(DateTime t) {
    final u = t.toUtc();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${u.year.toString().padLeft(4, '0')}-${two(u.month)}-${two(u.day)}'
        'T${two(u.hour)}:${two(u.minute)}:${two(u.second)}Z';
  }

  /// CESR qb64 for a 32-byte Blake3 digest: derivation code `E`, with one pad
  /// byte prepended so the code lands on a base64 character boundary.
  static String blake3QB64(List<int> data) =>
      qb64OfABlake3Digest(blake3(Uint8List.fromList(data)));

  /// The same qb64 for a 32-byte Blake3 digest that is already computed, as
  /// [Blake3InPieces] gives one for bytes that were never held together.
  static String qb64OfABlake3Digest(List<int> digest) {
    final padded = Uint8List.fromList([0, ...digest]);
    final b64 = base64Url.encode(padded).replaceAll('=', '');
    return 'E${b64.substring(1)}';
  }

  /// CESR qb64 for a 64-byte Ed25519 signature: code `0B`, two pad bytes.
  static String sigQB64(Uint8List signature) {
    final padded = Uint8List.fromList([0, 0, ...signature]);
    final b64 = base64Url.encode(padded).replaceAll('=', '');
    return '0B${b64.substring(2)}';
  }
}
