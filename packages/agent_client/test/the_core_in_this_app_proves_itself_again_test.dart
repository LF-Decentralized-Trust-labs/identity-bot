// The lifecycle is driven through the binding's own handler, as the engine
// drives it when the app moves between foreground and background.
// ignore_for_file: invalid_use_of_protected_member

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppLifecycleState, PlatformMessageResponseCallback;

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/a_socket_to_the_agent_io.dart';
import 'package:agent_client/services/backend_process_service.dart';
import 'package:agent_client/services/controller_signing_client.dart';
import 'package:agent_client/services/event_service.dart';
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

  test('nor is one made during the very first start', () async {
    // As when the program has just been opened: nothing is started yet.
    await phone.core!.stop();
    TheCoreInThisApp.forget();
    LocalOwnerSecret.forget();
    IdentityProfiles.mobileCore = MobileCoreService();
    final there = Completer<void>();
    final mayGoOn = Completer<void>();
    phone.onceStarted = () async {
      phone.onceStarted = null;
      phone.core!.beforeProving = () {
        if (!there.isCompleted) there.complete();
        return mayGoOn.future;
      };
    };
    final started = TheCoreIsSettled.during(IdentityProfiles.startTheActiveOne);
    await there.future;
    final core = phone.core!;
    final refused = expectLater(
        ProvingThisComputer.shared.post(at('/api/backup/export'), body: 'x'),
        throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
    final out = IdentityProfiles.lockTheOpenOne();
    final opened = IdentityProfiles.openAfterAuthenticating('abcdefabcdef');
    mayGoOn.complete();
    await started;
    await out;
    expect(await opened, isTrue);
    await refused;
    expect([...core.asked, ...phone.core!.asked],
        everyElement(isNot(contains('/api/backup/export'))));
  });

  for (final when in ['before', 'after']) {
    test('a request to an Identity Agent elsewhere is signed for by no other '
        'identity: made $when another is opened', () async {
      final agent = await _Program.on(0);
      addTearDown(agent.stop);
      final first = phone.core!;
      final url = Uri.parse('http://127.0.0.1:${agent.port}/api/x');
      final client = ControllerSigningClient(
          agentOrigin: url.origin,
          agentAid: 'EAgentOfTheFirst',
          localCoreOrigin: () => AgentConfig.coreBaseUrl,
          authentication: () async {
            // The gate is open again by the time this has an answer.
            if (when == 'before') {
              await IdentityProfiles.openAfterAuthenticating('abcdefabcdef');
            }
            return null;
          });
      Future<void>? opened;
      if (when == 'after') {
        opened = IdentityProfiles.openAfterAuthenticating('abcdefabcdef');
        while (TheCoreIsSettled.isSettled) {
          await Future<void>.delayed(Duration.zero);
        }
      }
      await expectLater(client.post(url, body: 'x'),
          throwsA(isA<ThisMachineCouldNotSign>()));
      await opened;
      expect(phone.core, isNot(same(first)));
      expect(phone.core!.asked, everyElement(isNot(contains('/sign'))));
      expect(agent.asked, isEmpty);
    });
  }

  test('a request made while its identity logs out is refused before the core '
      'has stopped, signed or not', () async {
    final mayStop = Completer<void>();
    IdentityProfiles.coreStopper = () => mayStop.future;
    addTearDown(() => IdentityProfiles.coreStopper = null);
    final out = IdentityProfiles.lockTheOpenOne();
    while (TheCoreIsSettled.isSettled) {
      await Future<void>.delayed(Duration.zero);
    }
    final signs = ControllerSigningClient(
        agentOrigin: 'http://127.0.0.1:1',
        agentAid: 'EAgentOfTheFirst',
        localCoreOrigin: () => AgentConfig.coreBaseUrl);
    final said = [
      for (final asked in [
        signs.get(Uri.parse('http://127.0.0.1:1/api/x')),
        ProvingThisComputer.shared.get(at('/api/profile')),
      ])
        asked
            .timeout(const Duration(seconds: 2))
            .then<Object>((r) => r, onError: (Object e) => e),
    ];
    final both = await Future.wait(said);
    mayStop.complete();
    await out;
    expect(both, [
      isA<ThisMachineCouldNotSign>(),
      isA<TheCoreInThisAppDidNotAnswer>(),
    ]);
  });

  test('two starts at once on a phone start one core', () async {
    await phone.core!.stop();
    IdentityProfiles.mobileCore = MobileCoreService();
    phone.starts = 0;
    await Future.wait([
      IdentityProfiles.startTheActiveOne(),
      IdentityProfiles.startTheActiveOne(),
    ]);
    expect(phone.starts, 1);
    final said = await ProvingThisComputer.shared.get(at('/api/profile'));
    expect(said.statusCode, 200);
  });

  group('a socket to the core', () {
    setUp(() => _Program.keepsSockets = true);
    tearDown(() {
      EventService.reset();
      _Program.keepsSockets = false;
      _Program.beforeASocket = null;
    });

    Future<void> until(bool Function() done) async {
      while (!done()) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
    }

    // The core that was stopped goes on sending on a socket that is open.
    test('ends when another identity is opened, and events then come from that '
        'one\'s core', () async {
      final heard = <String>[];
      final first = phone.core!;
      EventService.instance(AgentConfig.coreBaseUrl)
          .events
          .listen((e) => heard.add(e.type));
      await until(() => first.sockets.isNotEmpty);
      first.sockets.single.add('{"type":"before"}');
      await until(() => heard.isNotEmpty);

      await IdentityProfiles.openAfterAuthenticating('abcdefabcdef');
      final next = phone.core!;
      expect(next, isNot(same(first)));
      first.sockets.single.add('{"type":"of the first, after"}');
      await until(() => next.sockets.isNotEmpty);
      next.sockets.single.add('{"type":"of the next"}');
      await until(() => heard.length > 1);
      expect(heard, ['before', 'of the next']);
    }, timeout: const Timeout(Duration(seconds: 20)));

    test('ends when its identity logs out', () async {
      final channel =
          connectToTheAgent(at('/api/ws/events').replace(scheme: 'ws'));
      await channel.ready;
      final ended = channel.stream.drain<void>();
      await IdentityProfiles.lockTheOpenOne();
      await ended.timeout(const Duration(seconds: 2));
    });

    test('that cannot be opened again leaves no error unhandled', () async {
      final unhandled = <Object>[];
      final tried = Completer<void>();
      await IdentityProfiles.lockTheOpenOne();
      runZonedGuarded(() {
        EventService.instance(AgentConfig.coreBaseUrl).events.listen((_) {});
      }, (e, _) => unhandled.add(e),
          zoneSpecification: ZoneSpecification(print: (self, parent, zone, line) {
        if (line.contains('Reconnecting') && !tried.isCompleted) {
          tried.complete();
        }
        parent.print(zone, line);
      }));
      await tried.future;
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(unhandled, isEmpty);
    }, timeout: const Timeout(Duration(seconds: 20)));

    test('that is still being opened then does not open', () async {
      final there = Completer<void>();
      _Program.beforeASocket = () {
        there.complete();
        return Completer<void>().future; // it never answers
      };
      final failed = expectLater(
          connectToTheAgent(at('/api/ws/events').replace(scheme: 'ws'))
              .ready
              .timeout(const Duration(seconds: 2)),
          throwsA(isNot(isA<TimeoutException>())));
      await there.future;
      // Not by the core that ends: this one still holds the connection.
      IdentityProfiles.coreStopper = () async {};
      addTearDown(() => IdentityProfiles.coreStopper = null);
      await IdentityProfiles.lockTheOpenOne();
      await failed;
    });
  });

  group('on a computer', () {
    late _Program core;
    setUp(() async {
      TheCoreInThisApp.forget();
      core = await _Program.on(0, secret: 's' * 43);
      addTearDown(core.stop);
      AgentConfig.desktopPort = core.port;
      LocalOwnerSecret.use(core.secret!);
      IdentityProfiles.onDesktopForTest = true;
      IdentityProfiles.coreStopper = () async {};
      IdentityProfiles.coreStarter = (_) async {};
      addTearDown(() {
        IdentityProfiles.coreStopper = null;
        IdentityProfiles.coreStarter = null;
      });
    });

    // The core on that port is the next identity's by then: the port is the same.
    for (final (what, change) in <(String, Future<void> Function())>[
      ('another identity is opened', () => IdentityProfiles.switchTo('abcdefabcdef')),
      ('its identity logs out', IdentityProfiles.lockTheOpenOne),
    ]) {
      test('a request that waits is not sent once $what', () async {
        expect(await LocalOwnerSecret.proveTheCoreAt(AgentConfig.coreBaseUrl),
            isTrue);
        LocalOwnerSecret.askTheCoreAgain();
        core.asked.clear();
        final mayAnswer = Completer<void>();
        core.beforeProving = () => mayAnswer.future;
        final refused = expectLater(
            ProvingThisComputer.shared.post(at('/api/backup/export')),
            throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
        final socket = expectLater(
            connectToTheAgent(at('/api/ws/events').replace(scheme: 'ws')).ready,
            throwsA(anything));
        while (core.asked.length < 2) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        await change();
        mayAnswer.complete();
        await refused;
        await socket;
        expect(core.asked, everyElement(contains(_proof)));
      });

      test('nor is one made while $what', () async {
        final mayStop = Completer<void>();
        IdentityProfiles.coreStopper = () => mayStop.future;
        final changing = change();
        while (TheCoreIsSettled.isSettled) {
          await Future<void>.delayed(Duration.zero);
        }
        await expectLater(
            ProvingThisComputer.shared.post(at('/api/backup/export')),
            throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
        mayStop.complete();
        await changing;
        expect(core.asked, everyElement(contains(_proof)));
      });
    }

    test('the list a start hands its core is not handed to that of another '
        'identity', () async {
      IdentityProfiles.coreStarter = null;
      BackendProcessService.backendBinaryForTest = 'none is started';
      addTearDown(() {
        BackendProcessService.backendBinaryForTest = null;
        BackendProcessService.dataDirOverride = null;
      });
      // The core of each identity runs already, on the one port.
      Future<void> runs(String profile) async {
        await core.stop();
        core = await _Program.on(core.port, secret: profile * 4);
        addTearDown(core.stop);
        final dir = await IdentityProfiles.dataDirectoryFor(profile);
        File('$dir/${LocalOwnerSecret.fileName}')
            .writeAsStringSync(core.secret!);
        File('$dir/.port').writeAsStringSync('${core.port}');
      }

      Future<void> open(String profile) {
        IdentityProfiles.coreStopper = () => runs(profile);
        return IdentityProfiles.switchTo(profile);
      }

      Future<int> handed({required bool anotherOpens}) async {
        final list = Completer<ByteData?>();
        phone.list = list.future;
        await open('aaaaaaaaaaaa');
        while (phone.list != null) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        if (anotherOpens) await open('bbbbbbbbbbbb');
        list.complete(ByteData(2));
        await Future<void>.delayed(const Duration(milliseconds: 300));
        return core.asked
            .where((a) => a.contains('/api/measurement-list'))
            .length;
      }

      expect(await handed(anotherOpens: false), 1);
      expect(await handed(anotherOpens: true), 0);
    });

    test('one made afterwards is answered', () async {
      await IdentityProfiles.switchTo('abcdefabcdef');
      final said = await ProvingThisComputer.shared.get(at('/api/profile'));
      expect(said.statusCode, 200);
    });
  });

  test('logging out stops a core that was running before the front end was '
      'opened again', () async {
    final port = phone.core!.port;
    // The system ended the front end's screens and kept its process: what it
    // knew is gone, and the core still runs.
    IdentityProfiles.mobileCore = MobileCoreService();
    LocalOwnerSecret.forget();
    await IdentityProfiles.lockTheOpenOne();
    await expectLater(Socket.connect(InternetAddress.loopbackIPv4, port),
        throwsA(isA<SocketException>()));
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

  /// Whether a socket stays open, also once the program was stopped, and what
  /// happens before it opens.
  static bool keepsSockets = false;
  static Future<void> Function()? beforeASocket;
  final sockets = <WebSocket>[];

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
      await beforeASocket?.call();
      final socket = await WebSocketTransformer.upgrade(r);
      if (!keepsSockets) return socket.close();
      sockets.add(socket..listen((_) {}, onError: (_) {}));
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
    } else if (r.uri.path == '/api/controller/sign' && secret != null) {
      r.response.write(jsonEncode(
          {'controller_aid': 'E', 'signature': '0B', 'timestamp': 't'}));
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

  /// The list in the package, for the next start that reads it.
  Future<ByteData?>? list;

  @override
  Future<ByteData?>? send(String channel, ByteData? message) async {
    const codec = StandardMethodCodec();
    if (channel == 'flutter/assets') {
      final it = list;
      list = null;
      return it;
    }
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
