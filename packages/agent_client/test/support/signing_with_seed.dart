import 'dart:typed_data';

import 'package:agent_client/services/signing_a_ceremony_rotation.dart';
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;

/// A [CeremonySigner] for a key whose seed the test holds, placing its
/// signature where the device's own Identity Agent would: key [index] in `k`,
/// opening digest [ondex] of the event before unless [currentOnly]. The front
/// end of the Identity Agent app on a person's device holds no seed: the key is
/// held by the Identity Agent core beside it, which signs through
/// CeremonyDevice.
CeremonySigner signingWithSeed(Uint8List seed,
        {int index = 1, int ondex = 0, bool currentOnly = false}) =>
    (raw) async {
      final key = ed.newKeyFromSeed(seed);
      try {
        return DeviceSignature(ed.sign(key, raw),
            index: index, ondex: ondex, currentOnly: currentOnly);
      } finally {
        key.bytes.fillRange(0, key.bytes.length, 0);
      }
    };
