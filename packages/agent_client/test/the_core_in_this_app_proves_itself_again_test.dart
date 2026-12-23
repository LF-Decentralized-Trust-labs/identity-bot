// The lifecycle is driven through the binding's own handler, as the engine
// drives it when the app moves between foreground and background.
// ignore_for_file: invalid_use_of_protected_member

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppLifecycleState, PlatformMessageResponseCallback;

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/a_socket_to_the_agent_io.dart';
import 'package:agent_client/services/identity_profiles.dart';
import 'package:agent_client/services/mobile_core_service.dart';
import 'package:agent_client/services/profile_scope.dart';
import 'package:agent_client/services/the_core_in_this_app.dart';
import 'package:agent_client/services/the_core_is_settled.dart';
import 'package:agent_client/services/the_core_renews_its_attestation_on_resume.dart';
import 'package:agent_client/services/the_owner_at_this_computer.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show WidgetsFlutterBinding;
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:test/test.dart';

/// A phone's core proves that it holds the owner secret before anything is
/// sent to it, and proves it again after the app was in the background, where
/// the system can close its socket.
///
/// The whole path is the real one: [IdentityProfiles], [MobileCoreService] and
/// real sockets. Only the native side is a stand-in, reached over the method
/// channel as the real one is.
void main() {
  final phone = _Phone();
  final binding = _Binding(phone);
  void moveTo(AppLifecycleState s) => binding.handleAppLifecycleStateChanged(s);
  void leave() {
    moveTo(AppLifecycleState.inactive);
    moveTo(AppLifecycleState.hidden);
    moveTo(AppLifecycleState.paused);
  }

  void comeBack() {
    moveTo(AppLifecycleState.hidden);
    moveTo(AppLifecycleState.inactive);
    moveTo(AppLifecycleState.resumed);
  }

  late Directory root;
  _Program? other;

  setUpAll(() {
    moveTo(AppLifecycleState.resumed);
    // What else is asked on the way back is not what these count.
    TheCoreRenewsItsAttestationOnResume.ask = () async {};
  });
  tearDownAll(TheCoreRenewsItsAttestationOnResume.uninstallForTest);

  setUp(() async {
    SharedPreferences.setMockInitialValues({});
    ProfileScope.resetCacheForTest();
    TheCoreIsSettled.reset();
    TheCoreInThisApp.forget();
    LocalOwnerSecret.forget();
    if (binding.lifecycleState != AppLifecycleState.resumed) comeBack();
    root = await Directory.systemTemp.createTemp('core-proves-itself');
    IdentityProfiles.rootOverride = root.path;
    IdentityProfiles.onDesktopForTest = false;
    IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {};
    IdentityProfiles.mobileCore = MobileCoreService();
    phone.starts = 0;
    await TheCoreIsSettled.during(IdentityProfiles.startTheActiveOne);
    // What a start leaves running has been answered.
    await Future<void>.delayed(const Duration(milliseconds: 50));
    phone.core!.asked.clear();
  });

  tearDown(() async {
    await other?.stop();
    other = null;
    await phone.core?.stop();
    phone.core = null;
    IdentityProfiles.mobileCore = null;
    IdentityProfiles.rootOverride = null;
    IdentityProfiles.onDesktopForTest = null;
    AgentConfig.desktopPort = AgentConfig.defaultDesktopPort;
    AgentConfig.mobilePort = AgentConfig.defaultMobilePort;
    TheCoreInThisApp.forget();
    TheCoreIsSettled.reset();
    LocalOwnerSecret.forget();
    await root.delete(recursive: true);
  });

  Uri at(String path) => Uri.parse('${AgentConfig.coreBaseUrl}$path');

  /// The system closes the core's socket, and another server listens there.
  Future<_Program> anotherServerTakesThePort() async {
    final port = phone.core!.port;
    await phone.core!.stop();
    return other = await _Program.on(port);
  }

  test('a server that cannot prove itself is sent only the question', () async {
    leave();
    final it = await anotherServerTakesThePort();
    comeBack();

    final said = await ProvingThisComputer.shared
        .post(at('/api/backup/export'), body: 'where=here');

    expect(said.statusCode, 200);
    expect(it.secrets, isEmpty);
    expect(it.asked.where((a) => !a.contains(_proof)), isEmpty);
    expect(phone.starts, 2, reason: 'the core was started again');
    expect(phone.core!.port, isNot(it.port));
    expect(phone.core!.asked, contains('POST /api/backup/export where=here'));
    expect(phone.core!.secrets.toSet(), {LocalOwnerSecret.current});
  });

  test('coming back brings back a core another server answers for', () async {
    leave();
    final it = await anotherServerTakesThePort();
    comeBack();
    await IdentityProfiles.ensureActiveOneRunning();
    expect(it.secrets, isEmpty);
    expect(phone.starts, 2);
  });

  test('while the app is away the core is asked before every request',
      () async {
    leave();
    // It was itself a moment ago, and still in the background it no longer is.
    await ProvingThisComputer.shared.get(at('/api/profile'));
    final it = await anotherServerTakesThePort();
    final said = await ProvingThisComputer.shared.get(at('/api/profile'));
    expect(said.statusCode, 200);
    expect(it.secrets, isEmpty);
    expect(it.asked.where((a) => !a.contains(_proof)), isEmpty);
  });

  test('a core that is still there is asked once and not started again',
      () async {
    leave();
    comeBack();
    for (var i = 0; i < 3; i++) {
      await ProvingThisComputer.shared.get(at('/api/$i'));
    }
    expect(phone.starts, 1);
    expect(phone.core!.asked, ['GET $_proof ', 'GET /api/0 ', 'GET /api/1 ',
        'GET /api/2 ']);
    expect(phone.core!.secrets, hasLength(3));
  });

  test('an answer to a question asked before the app left does not count after',
      () async {
    final core = phone.core!;
    final mayAnswer = Completer<void>();
    LocalOwnerSecret.askTheCoreAgain();
    core.beforeProving = () => mayAnswer.future;
    final asking = LocalOwnerSecret.proveTheCoreAt(AgentConfig.coreBaseUrl);
    while (core.asked.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    leave();
    comeBack();
    mayAnswer.complete();
    await asking;
    expect(LocalOwnerSecret.headersFor(at('/')), isEmpty);
  });

  test('an answer made with the secret of the core before does not count',
      () async {
    final core = phone.core!;
    final mayAnswer = Completer<void>();
    core.beforeProving = () => mayAnswer.future;
    final asking = LocalOwnerSecret.proveTheCoreAt(AgentConfig.coreBaseUrl);
    while (core.asked.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    LocalOwnerSecret.use(LocalOwnerSecret.mint());
    mayAnswer.complete();
    expect(await asking, isFalse);
    expect(LocalOwnerSecret.headersFor(at('/')), isEmpty);
  });

  test('a request is not sent to the identity opened while the core proved '
      'itself', () async {
    final core = phone.core!;
    leave();
    comeBack();
    final mayAnswer = Completer<void>();
    core.beforeProving = () => mayAnswer.future;
    final refused = expectLater(
        ProvingThisComputer.shared.post(at('/api/backup/export'), body: 'x'),
        throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
    while (core.asked.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    final opened = TheCoreIsSettled.during(IdentityProfiles.beginANewOne);
    mayAnswer.complete();
    await opened;
    await refused;
    expect([...core.asked, ...phone.core!.asked],
        everyElement(isNot(contains('/api/backup/export'))));
  });

  test('a core this app stopped has to prove itself again', () async {
    await IdentityProfiles.mobileCore!.stopCore();
    expect(LocalOwnerSecret.headersFor(at('/')), isEmpty);
  });

  test('so has one it stopped whatever the native side said', () async {
    await IdentityProfiles.mobileCore!.forceStopped();
    expect(LocalOwnerSecret.headersFor(at('/')), isEmpty);
  });

  test('asking whether the core is up asks only for the proof', () async {
    expect(await IdentityProfiles.mobileCore!.waitForReady(), isTrue);
    expect(await IdentityProfiles.mobileCore!.isHealthy(), isTrue);
    expect(phone.core!.asked, everyElement('GET $_proof '));
    expect(phone.core!.secrets, isEmpty);
  });

  test('a request made during a start waits for nothing and is still only '
      'sent to a core that proves itself', () async {
    leave();
    final it = await anotherServerTakesThePort();
    comeBack();
    await TheCoreIsSettled.during(() async {
      await expectLater(ProvingThisComputer.shared.get(at('/api/profile')),
          throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
    });
    expect(it.asked.where((a) => !a.contains(_proof)), isEmpty);
    expect(phone.starts, 1);
  });

  for (final first in [true, false]) {
    test('nothing is sent to where a ${first ? 'first start' : 'restart'} did '
        'not finish', () async {
      await phone.core!.stop();
      if (first) {
        TheCoreInThisApp.forget();
        LocalOwnerSecret.forget();
      }
      IdentityProfiles.mobileCore = _Impatient();
      // The core takes a port and is gone before it could prove itself there.
      phone.onceStarted = () async {
        phone.onceStarted = null;
        other = await anotherServerTakesThePort();
      };
      await expectLater(
          TheCoreIsSettled.during(IdentityProfiles.startTheActiveOne),
          throwsException);
      phone.cannotStart = true;
      addTearDown(() => phone.cannotStart = false);
      await expectLater(
          ProvingThisComputer.shared.post(at('/api/backup/export'), body: 'x'),
          throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
      expect(other!.asked.where((a) => !a.contains(_proof)), isEmpty);
    });
  }

  test('the question is not passed on to another address', () async {
    leave();
    final it = await anotherServerTakesThePort();
    final elsewhere = await _Program.on(0);
    addTearDown(elsewhere.stop);
    it.sendsOnTo = Uri.parse('http://127.0.0.1:${elsewhere.port}/there');
    expect(await LocalOwnerSecret.proveTheCoreAt(AgentConfig.coreBaseUrl),
        isFalse);
    expect(elsewhere.asked, isEmpty);
  });

  test('a socket is opened only to a core that proves itself', () async {
    Uri events() => at('/api/ws/events').replace(scheme: 'ws');
    leave();
    comeBack();
    final channel = connectToTheAgent(events());
    await channel.ready;
    await channel.sink.close();
    expect(phone.core!.secrets, [LocalOwnerSecret.current]);

    leave();
    final it = await anotherServerTakesThePort();
    comeBack();
    await expectLater(connectToTheAgent(events()).ready, throwsA(anything));
    expect(it.asked.where((a) => !a.contains(_proof)), isEmpty);
    expect(it.secrets, isEmpty);

    // Brought back on another port, it is reached by the address it had.
    final before = events();
    await IdentityProfiles.ensureActiveOneRunning();
    expect(events(), isNot(before));
    final again = connectToTheAgent(before);
    await again.ready;
    await again.sink.close();
    expect(phone.core!.secrets, [LocalOwnerSecret.current]);
  });

  test('on a desktop a core that refused a connection is asked again',
      () async {
    // Nothing is registered there: the core is a process of its own.
    TheCoreInThisApp.forget();
    final port = phone.core!.port;
    await phone.core!.stop();
    await expectLater(ProvingThisComputer.shared.get(at('/api/profile')),
        throwsA(isA<http.ClientException>()));
    final it = other = await _Program.on(port);
    await ProvingThisComputer.shared.get(at('/api/profile'));
    expect(it.secrets, isEmpty);
    expect(it.asked.last, 'GET /api/profile ');
    expect(it.kept, isFalse,
        reason: 'a later request must not go out on that connection');

    // Nor a socket, and it is opened once the core is there again.
    final channel =
        connectToTheAgent(at('/api/ws/events').replace(scheme: 'ws'));
    await channel.ready;
    await channel.sink.close();
    expect(it.secrets, isEmpty);
    await it.stop();
    phone.core = await _Program.on(port, secret: LocalOwnerSecret.current);
    final again =
        connectToTheAgent(at('/api/ws/events').replace(scheme: 'ws'));
    await again.ready;
    await again.sink.close();
    expect(phone.core!.secrets, [LocalOwnerSecret.current]);
  });
}

/// Waits a moment, not ten seconds, for a core that is not there.
class _Impatient extends MobileCoreService {
  @override
  Future<bool> waitForReady({Duration timeout = Duration.zero}) =>
      super.waitForReady(timeout: const Duration(milliseconds: 300));
}

const _proof = '/api/local-owner/proof';

/// Something listening on a port of this computer. With a [secret] it is a
/// core; without one it answers everything and can prove nothing.
class _Program {
  _Program._(this._server, this.secret) {
    _server.listen(_answer);
  }

  static Future<_Program> on(int port, {String? secret}) async =>
      _Program._(await HttpServer.bind('127.0.0.1', port), secret);

  final HttpServer _server;
  final String? secret;
  late final int port = _server.port;
  Future<void> Function()? beforeProving;

  /// Where it redirects every request, if anywhere.
  Uri? sendsOnTo;

  /// Whether the last request asked for its connection to be kept.
  bool? kept;

  /// What reached it: method, path and body.
  final asked = <String>[];

  /// The owner secret of every request that carried one.
  final secrets = <String>[];

  Future<void> _answer(HttpRequest r) async {
    kept = r.persistentConnection;
    final carried = r.headers.value(LocalOwnerSecret.header);
    if (carried != null) secrets.add(carried);
    if (WebSocketTransformer.isUpgradeRequest(r)) {
      asked.add('SOCKET ${r.uri.path}');
      await (await WebSocketTransformer.upgrade(r)).close();
      return;
    }
    asked.add('${r.method} ${r.uri.path} ${await utf8.decoder.bind(r).join()}');
    final secret = this.secret;
    final onward = sendsOnTo;
    if (onward != null) return r.response.redirect(onward);
    if (r.uri.path == _proof && secret != null) {
      await beforeProving?.call();
      r.response.write(jsonEncode({
        'proof': LocalOwnerSecret.proof(
            secret, r.uri.queryParameters['nonce']!, port)
      }));
    } else {
      r.response.write('{}');
    }
    await r.response.close();
  }

  Future<void> stop() => _server.close(force: true);
}

/// The native side of a phone app: starts and stops the core it is asked to.
class _Phone implements BinaryMessenger {
  _Program? core;
  int starts = 0;
  bool cannotStart = false;
  Future<void> Function()? onceStarted;

  @override
  Future<ByteData?>? send(String channel, ByteData? message) async {
    const codec = StandardMethodCodec();
    if (channel != 'com.identityagent/mobilecore') return null;
    final call = codec.decodeMethodCall(message);
    switch (call.method) {
      case 'startServer':
        final secret = (call.arguments as Map)['localOwnerSecret'] as String;
        if (cannotStart) {
          return codec.encodeErrorEnvelope(code: 'START_FAILED');
        }
        starts++;
        // The port it had, or another when that is held, as the core does.
        try {
          core = await _Program.on(core?.port ?? 0, secret: secret);
        } on SocketException {
          core = await _Program.on(0, secret: secret);
        }
        AgentConfig.desktopPort = core!.port;
        await onceStarted?.call();
        return codec.encodeSuccessEnvelope({'port': core!.port});
      case 'stopServer':
        await core?.stop();
        return codec.encodeSuccessEnvelope({'status': 'stopped'});
    }
    return null;
  }

  @override
  void setMessageHandler(String channel, MessageHandler? handler) {}

  @override
  Future<void> handlePlatformMessage(String channel, ByteData? data,
      PlatformMessageResponseCallback? callback) async {}
}

class _Binding extends WidgetsFlutterBinding {
  _Binding(this._phone);
  final _Phone _phone;
  @override
  BinaryMessenger createBinaryMessenger() => _phone;
}
