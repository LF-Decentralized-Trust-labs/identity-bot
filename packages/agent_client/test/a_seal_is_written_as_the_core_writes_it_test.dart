import 'dart:convert';
import 'dart:io';

import 'package:agent_client/crypto/event_seal.dart';
import 'package:test/test.dart';

/// The vectors are the Go package's file, read in place: the core and this
/// package write the same seal bytes or one of the two tests fails. Run from
/// packages/agent_client.
void main() {
  final v = jsonDecode(
      File('../../identity-agent-core/drivers/event-seal-vectors.json')
          .readAsStringSync()) as Map<String, dynamic>;

  test('every event seal is the bytes the core writes', () {
    final cases = (v['event_seals'] as List).cast<Map<String, dynamic>>();
    expect(cases, isNotEmpty);
    for (final c in cases) {
      expect(
          jsonEncode(
              eventSeal(c['i'] as String, c['s'] as String, c['d'] as String)),
          c['seal']);
    }
  });

  test('every owner seal is the bytes the core writes', () {
    final cases = (v['owner_seals'] as List).cast<Map<String, dynamic>>();
    expect(cases, isNotEmpty);
    for (final c in cases) {
      expect(jsonEncode(ownerSeal(c['owner'] as String)), c['seal']);
    }
  });
}
