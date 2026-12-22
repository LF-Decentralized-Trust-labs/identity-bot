// The lifecycle is driven through the binding's own handler, as the engine
// drives it when the app moves between foreground and background.
// ignore_for_file: invalid_use_of_protected_member

import 'dart:ui' show AppLifecycleState;

import 'package:agent_client/services/point_this_app_at_its_agent.dart';
import 'package:agent_client/services/the_core_renews_its_attestation_on_resume.dart';
import 'package:flutter/widgets.dart' show WidgetsFlutterBinding;
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:test/test.dart';

// The core's own timer stops while a device sleeps, so the app asks it to
// renew its self-attestation the moment the app is back in the foreground.
void main() {
  final binding = WidgetsFlutterBinding.ensureInitialized();
  void moveTo(AppLifecycleState s) => binding.handleAppLifecycleStateChanged(s);

  tearDown(() {
    TheCoreRenewsItsAttestationOnResume.uninstallForTest();
    moveTo(AppLifecycleState.resumed);
  });

  test('coming back to the foreground asks the core to renew', () async {
    moveTo(AppLifecycleState.resumed);
    var asked = 0;
    TheCoreRenewsItsAttestationOnResume.ask = () async => asked++;
    TheCoreRenewsItsAttestationOnResume.install();
    TheCoreRenewsItsAttestationOnResume.install(); // the core started again

    moveTo(AppLifecycleState.inactive);
    moveTo(AppLifecycleState.hidden);
    moveTo(AppLifecycleState.paused);
    expect(asked, 0, reason: 'going to the background asks nothing');

    moveTo(AppLifecycleState.hidden);
    moveTo(AppLifecycleState.inactive);
    moveTo(AppLifecycleState.resumed);
    expect(asked, 1,
        reason: 'one resume asks once, however many times the core was started');
  });

  test('a core that cannot be reached on resume breaks nothing', () async {
    moveTo(AppLifecycleState.resumed);
    var asked = 0;
    TheCoreRenewsItsAttestationOnResume.ask = () async {
      asked++;
      throw Exception('connection refused');
    };
    TheCoreRenewsItsAttestationOnResume.install();
    moveTo(AppLifecycleState.inactive);
    moveTo(AppLifecycleState.resumed);
    await Future<void>.delayed(Duration.zero);
    expect(asked, 1);
  });

  // Every start, every adoption of a core already running and every profile
  // switch points the Flutter app at its agent, so that is where it listens.
  test('pointing the Flutter app at its agent starts the listening', () async {
    SharedPreferences.setMockInitialValues({});
    moveTo(AppLifecycleState.resumed);
    var asked = 0;
    TheCoreRenewsItsAttestationOnResume.ask = () async => asked++;
    final nothingAnswers =
        MockClient((_) async => http.Response('', 503));
    try {
      await pointThisAppAtItsAgent(using: nothingAnswers);
    } catch (_) {
      // Telling the core which half it runs fails here; that is not this test.
    }
    moveTo(AppLifecycleState.inactive);
    moveTo(AppLifecycleState.resumed);
    expect(asked, 1);
  });
}
