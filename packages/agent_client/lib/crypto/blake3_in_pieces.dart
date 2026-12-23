import 'dart:typed_data';

// The package's one-call functions take the whole input. The state they are
// built on takes it a piece at a time, and is not among what the package
// exports, so it is taken from where it is defined.
// ignore: implementation_imports
import 'package:blake3_dart/src/blake3_compact.dart' show HashContext;

import 'owner_signature.dart';

/// Blake3-256 of bytes given a piece at a time, for what is too large to
/// hold: an archive as it arrives. The digest is the one
/// [OwnerSignature.blake3QB64] gives for the same bytes held together.
class Blake3InPieces {
  final _state = HashContext.unkeyed();

  /// Takes the next piece.
  void add(Uint8List piece) => _state.update(piece);

  /// The digest of everything added, in qb64. Nothing is added after it.
  String qb64() {
    final out = Uint8List(32);
    _state.finalize(out);
    return OwnerSignature.qb64OfABlake3Digest(out);
  }
}
