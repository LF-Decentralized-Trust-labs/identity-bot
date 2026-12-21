import 'package:agent_client/models/what_the_watcher_found.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:test/test.dart';

// A witness can hold a rotation of an identity, signed by the keys its key
// history committed to, that replaces events this device holds. The core
// keeps that as an alert of its own kind. A front end must not read it as a
// fork: nothing was signed twice, and no contact is blocked by it.
void main() {
  final asTheCoreAnswers = {
    'id': 9,
    'aid': 'EMine',
    'sequence_num': 1,
    'detected_at': 't',
    'acknowledged': false,
    'resolved': false,
    'kind': 'recovery',
    'evidence': {
      'kind': 'recovery',
      'sequence_number': 1,
      'identifier': 'EMine',
      'held_message_b64': 'aGVsZA==',
      'rival_message_b64': 'cm90YXRpb24=',
      'watcher': 'BWitness',
      'events': [
        {'role': 'held', 'type': 'ixn', 'said': 'EHeld', 'signing_keys': ['DOld']},
        {'role': 'rival', 'type': 'rot', 'said': 'ERot', 'signing_keys': ['DNext']},
      ],
    },
  };

  test('a recovery alert is rotated elsewhere, blocks nothing, and carries both events', () {
    final alert = WatcherAlert.fromJson(asTheCoreAnswers);
    expect(alert.isRotatedElsewhere, isTrue);
    expect(alert.blocksContact, isFalse);
    expect(alert.isWatcherFlag, isFalse);
    expect(alert.evidence, isNotNull);
    expect(alert.evidence!.hasBoth, isTrue);
    expect(alert.evidence!.heldDetail!.type, 'ixn');
    expect(alert.evidence!.rivalDetail!.typeLabel, 'rotation');
  });

  test('a duplicity alert is not read as rotated elsewhere', () {
    final fork = WatcherAlert.fromJson({...asTheCoreAnswers, 'kind': 'duplicity'});
    expect(fork.isRotatedElsewhere, isFalse);
    expect(fork.blocksContact, isTrue);
  });

  test('the words name who was rotated and claim no fork', () {
    final words = rotatedElsewhereWords('Your identity');
    expect(words, contains('Your identity'));
    expect(words, isNot(contains('two different versions')));
    expect(words, isNot(equals(forkedHistoryWords('Your identity'))));
  });

  test('open recoveries are counted apart from open alerts', () {
    final status = WatcherStatus.fromJson({'running': true, 'state': 'checking', 'open_alerts': 0, 'open_recoveries': 1});
    expect(status.openAlerts, 0);
    expect(status.openRecoveries, 1);
    expect(WatcherStatus.fromJson({'running': true, 'state': 'checking'}).openRecoveries, 0);
  });

  test('an identity says when it was rotated elsewhere', () {
    final stopped = IdentityResponse.fromJson({'initialized': true, 'aid': 'EMine', 'rotated_elsewhere': 'ERot'});
    expect(stopped.isRotatedElsewhere, isTrue);
    expect(stopped.rotatedElsewhere, 'ERot');
    expect(IdentityResponse.fromJson({'initialized': true, 'aid': 'EMine'}).isRotatedElsewhere, isFalse);
  });
}
