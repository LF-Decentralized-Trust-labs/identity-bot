import 'dart:convert';
import 'dart:io';

import 'package:agent_client/services/key_math.dart';
import 'package:agent_client/services/the_ceremony_this_device_agreed_to.dart';
import 'package:test/test.dart';

import 'support/the_core.dart';

void main() {
  late KeyMath km;
  setUpAll(() async {
    km = await keyMathOf(await buildTheCore('zz-core'));
  });

  // The fixtures are what the organisation's Identity Agent really answered for
  // a change that brings an owner in beside the founding one
  // (identity-agent-core/server, TestTheTermsHaveTheFieldsThePhoneReads keeps
  // their fields matching and writes them): the terms, and the one rotation
  // they describe.
  test('the core\'s real terms and rotation are what the phone expects, as each owner', () async {
    final j = jsonDecode(File('test/fixtures/an_owners_ceremony_terms.json').readAsStringSync())
        as Map<String, dynamic>;
    final e = jsonDecode(File('test/fixtures/an_owners_ceremony_event.json').readAsStringSync())
        as Map<String, dynamic>;
    final terms = CeremonyReading('signing', CeremonyTerms.fromJson(j)).terms!;
    expect(terms.owners, hasLength(2));
    expect(terms.owners.first.existing, isTrue);
    expect(terms.owners.last.existing, isFalse);
    // The owner brought in comes with the proof their own identity gave,
    // naming the keys the rotation lists for them.
    expect(terms.owners.last.binding, isNotNull);
    // The label typed when the ceremony started is not served as a name.
    expect(terms.owners.last.name, isEmpty);
    expect(terms.owners.last.label, isNotEmpty);
    // What the device's own Identity Agent is told of them: their proof and
    // the code the person confirmed, which it checks.
    final added = terms.added({terms.owners.last.aid: '0000 1111 2222 3333 4444'});
    expect(added.single['statement'], terms.owners.last.binding!['statement']);
    expect(added.single['compared_code'], '0000 1111 2222 3333 4444');
    final raw = base64Decode(e['raw_b64'] as String);
    for (final o in terms.owners) {
      final expected = terms.expectedFor(o.aid);
      await expected.requireIn(km, raw);
      // The founding owner reveals a committed key; the owner brought in
      // signs with a key in force.
      expect(expected.place!.currentOnly, !o.existing, reason: o.name);
    }
  });

  // A routine change of the machine's key says so, and an agreement to one
  // is not an agreement to the other.
  test('whether the machine gets a new key is part of what is agreed', () {
    final j = jsonDecode(File('test/fixtures/an_owners_ceremony_terms.json').readAsStringSync())
        as Map<String, dynamic>;
    final kept = CeremonyTerms.fromJson(j);
    final renewed = CeremonyTerms.fromJson({...j, 'new_machine_key': true});
    expect(kept.newMachineKey, isFalse);
    expect(renewed.newMachineKey, isTrue);
    expect(CeremonyAgreement.of(kept).differenceFrom(kept), isNull);
    expect(CeremonyAgreement.of(kept).differenceFrom(renewed), isNotNull);
  });
}
