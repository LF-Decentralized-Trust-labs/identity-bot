import 'dart:io';

import 'package:agent_client/services/a_loopback_address.dart';
import 'package:agent_client/services/black_box_adoption.dart';
import 'package:agent_client/services/root_seed_handoff.dart';
import 'package:test/test.dart';

// The root-seed handoff and an adoption link both ask whether an address is
// this device. They ask one function, so they answer alike for every address,
// including the ones the adoption link once spelled out for itself.

const loopback = [
  'http://localhost:8080',
  'http://LOCALHOST:8080',
  'http://127.0.0.1:8080',
  'http://[::1]:8080',
];

const notLoopback = [
  'http://agent.example:8080',
  'http://localhost.example:8080',
  'http://127.0.0.2:8080',
  'http://10.0.0.1:8080',
  'http://[::2]:8080',
  'not a url',
  '',
];

Uri adoptionLinkTo(String box, String state) =>
    Uri.parse('identity-agent://adopt').replace(queryParameters: {
      'state': state,
      'box_url': box,
      'adoption_code': 'CODE123',
    });

/// Whether an adoption link to [box] over plain http is taken as one to this
/// device: plain http is allowed only for loopback.
bool adoptionTakesAsThisDevice(String box) {
  final a = BlackBoxAdoption();
  final started = a.begin(provisioningPage: Uri.parse('https://provider.example/provision'));
  try {
    a.accept(adoptionLinkTo(box, started.queryParameters['state']!));
    return true;
  } on AdoptionRefused {
    return false;
  }
}

void main() {
  for (final url in loopback) {
    test('$url is this device, to both the handoff and an adoption link', () {
      expect(isALoopbackAddress(url), isTrue);
      expect(RootSeedHandoff.isLocalCore(url), isTrue);
      expect(adoptionTakesAsThisDevice(url), isTrue);
    });
  }
  for (final url in notLoopback) {
    test('"$url" is not this device, to either', () {
      expect(isALoopbackAddress(url), isFalse);
      expect(RootSeedHandoff.isLocalCore(url), isFalse);
      expect(adoptionTakesAsThisDevice(url), isFalse);
    });
  }

  // Every file is read, so a new one is checked without being listed.
  test('no other file in this package spells out the loopback addresses', () {
    final copies = <String>[];
    for (final f in Directory('lib').listSync(recursive: true).whereType<File>()) {
      if (!f.path.endsWith('.dart') || f.path.endsWith('a_loopback_address.dart')) continue;
      // Any string literal naming localhost, outside comments: a comparison,
      // a set or a list of the addresses is a copy all the same.
      final code = f.readAsLinesSync().where((l) => !l.trimLeft().startsWith('//')).join('\n');
      if (RegExp(r"""['"]localhost['"]""").hasMatch(code)) copies.add(f.path);
    }
    expect(copies, isEmpty, reason: 'call isALoopbackAddress instead');
  });
}
