import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:agent_client/services/identity_profiles.dart';
import 'package:agent_client/services/mobile_core_service.dart';
import 'package:agent_client/services/profile_scope.dart';
import 'package:agent_client/services/the_core_in_this_app.dart';
import 'package:agent_client/services/the_core_is_settled.dart';
import 'package:agent_client/services/the_owner_at_this_computer.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:test/test.dart';

/// A core that runs inside the app loses its listening socket when the system
/// suspends the app. These use real sockets on this computer: the port is
/// closed as the system closes it, so what a request meets is a real refused
/// connection and not a stand-in's idea of one.
void main() {
  late _Core core;
  late Directory root;
  late String profile;

  setUp(() async {
    SharedPreferences.setMockInitialValues({});
    ProfileScope.resetCacheForTest();
    TheCoreIsSettled.reset();
    TheCoreInThisApp.forget();
    LocalOwnerSecret.forget();
    root = await Directory.systemTemp.createTemp('core-in-app');
    IdentityProfiles.rootOverride = root.path;
    IdentityProfiles.onDesktopForTest = false;
    IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {};
    core = _Core();
    IdentityProfiles.mobileCore = core;
    await TheCoreIsSettled.during(IdentityProfiles.startTheActiveOne);
    profile = await ProfileScope.activeId();
    core.asked.clear();
  });

  tearDown(() async {
    await core.suspend();
    IdentityProfiles.mobileCore = null;
    IdentityProfiles.rootOverride = null;
    IdentityProfiles.onDesktopForTest = null;
    AgentConfig.desktopPort = AgentConfig.defaultDesktopPort;
    TheCoreInThisApp.forget();
    TheCoreIsSettled.reset();
    LocalOwnerSecret.forget();
    if (await root.exists()) await root.delete(recursive: true);
  });

  Uri at(String path) => Uri.parse('${AgentConfig.coreBaseUrl}$path');

  test('a request that finds nothing listening brings the core back and is '
      'answered', () async {
    await core.suspend();
    final said = await ProvingThisComputer.shared.get(at('/api/backup/status'));
    expect(said.statusCode, 200);
    expect(core.starts, 2, reason: 'started once, and once more');
    expect(core.asked, ['GET /api/backup/status ']);
  });

  test('what is sent again is the whole request, once', () async {
    await core.suspend();
    final said = await ProvingThisComputer.shared
        .post(at('/api/backup/export'), body: 'where=here');
    expect(said.statusCode, 200);
    expect(core.asked, ['POST /api/backup/export where=here']);
  });

  test('a multipart body is sent again whole too', () async {
    await core.suspend();
    final request = http.MultipartRequest('POST', at('/api/restore'))
      ..fields['name'] = 'archive';
    final said = await ProvingThisComputer.shared.send(request);
    expect(said.statusCode, 200);
    expect(core.asked.single, contains('name="name"'));
    expect(core.asked.single, contains('archive'));
  });

  test('a request made while the core comes back waits for it, and is not '
      'refused in between', () async {
    await core.suspend();
    final mayFinish = Completer<void>();
    final back = TheCoreIsSettled.during(() async {
      await mayFinish.future;
      await IdentityProfiles.ensureActiveOneRunning();
    });
    var answered = false;
    final pending = ProvingThisComputer.shared
        .get(at('/api/backup/status'))
        .whenComplete(() => answered = true);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(answered, isFalse);
    expect(core.starts, 1, reason: 'the request must not start a second core');

    mayFinish.complete();
    await back;
    expect((await pending).statusCode, 200);
    expect(core.starts, 2);
  });

  test('several refused at once bring it back once', () async {
    await core.suspend();
    final all = await Future.wait([
      for (var i = 0; i < 5; i++)
        ProvingThisComputer.shared.get(at('/api/$i')),
    ]);
    expect(all.map((r) => r.statusCode), everyElement(200));
    expect(core.starts, 2);
  });

  test('a core that comes back on another port is followed there', () async {
    final before = at('/api/backup/status');
    await core.suspend();
    core.takesAnotherPort = true;
    expect((await ProvingThisComputer.shared.get(before)).statusCode, 200);
    expect(AgentConfig.desktopPort, isNot(before.port));
    // And a service made before still has the old address.
    expect((await ProvingThisComputer.shared.get(before)).statusCode, 200);
    expect(core.starts, 2);
  });

  test('a core that cannot be brought back is said in words', () async {
    await core.suspend();
    core.cannotStart = true;
    await expectLater(
        ProvingThisComputer.shared.get(at('/api/backup/status')),
        throwsA(isA<http.ClientException>().having(
            (e) => '$e',
            'what a screen shows',
            'The Identity Agent on this device is not answering. '
                'Try again in a moment.')));

    // Not for good: the next request tries again.
    core.cannotStart = false;
    expect((await ProvingThisComputer.shared.get(at('/'))).statusCode, 200);
  });

  test('a connection that broke after it was made is not sent again',
      () async {
    core.hangsUp = true;
    await expectLater(
        ProvingThisComputer.shared.post(at('/api/backup/export')),
        throwsA(isA<http.ClientException>()));
    expect(core.asked, hasLength(1),
        reason: 'the core may have done it, so asking twice could do it twice');
    expect(core.starts, 1);
  });

  test('a request made of one identity is not delivered to the one opened '
      'while it waited', () async {
    await core.suspend();
    core.beforeStart = () async {
      core.beforeStart = null;
      // The person opens another identity while this is being brought back.
      unawaited(TheCoreIsSettled.during(IdentityProfiles.beginANewOne));
    };
    await expectLater(
        ProvingThisComputer.shared.post(at('/api/backup/export')),
        throwsA(isA<TheCoreInThisAppDidNotAnswer>()
            .having((e) => '$e', 'words', contains('Another identity'))));
    expect(core.asked, isEmpty);
    expect(await ProfileScope.activeId(), isNot(profile));
  });

  test('a locked identity is not started by a request', () async {
    await core.suspend();
    await File('${await IdentityProfiles.directoryFor(profile)}'
            '${Platform.pathSeparator}locked')
        .writeAsString('');
    expect(await IdentityProfiles.activeIsLocked(), isTrue);
    await expectLater(ProvingThisComputer.shared.get(at('/api/profile')),
        throwsA(isA<TheCoreInThisAppDidNotAnswer>()));
    expect(core.starts, 1);
  });

  test('what a start asks of the core does not wait for the start to end',
      () async {
    IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {
      await ProvingThisComputer.shared.get(at('/api/controller/front-end-for'));
    };
    await core.suspend();
    await TheCoreIsSettled.during(IdentityProfiles.ensureActiveOneRunning)
        .timeout(const Duration(seconds: 10));
    expect(core.asked, ['GET /api/controller/front-end-for ']);
  });

  test('a request to anywhere else is neither held nor repeated', () async {
    final elsewhere = await ServerSocket.bind('127.0.0.1', 0);
    final url = Uri.parse('http://127.0.0.1:${elsewhere.port}/');
    await elsewhere.close();
    final never = Completer<void>();
    unawaited(TheCoreIsSettled.during(() => never.future));
    await expectLater(ProvingThisComputer.shared.get(url),
        throwsA(isNot(isA<TheCoreInThisAppDidNotAnswer>())));
    expect(core.starts, 1);
    never.complete();
  });

  test('asking whether the core answers does not bring it back', () async {
    await core.suspend();
    final probe = ProvingThisComputer.toSeeIfItAnswers();
    await expectLater(probe.get(at('/api/health')),
        throwsA(isNot(isA<TheCoreInThisAppDidNotAnswer>())));
    expect(core.starts, 1);
    probe.close();
  });

  test('work left running by a start waits like any other once it has ended',
      () async {
    final goOn = Completer<void>();
    late Future<bool> inside;
    late Future<bool> after;
    await TheCoreIsSettled.during(() async {
      inside = Future(() => TheCoreIsSettled.isRunningThis);
      await inside;
      after = goOn.future.then((_) => TheCoreIsSettled.isRunningThis);
    });
    goOn.complete();
    expect(await inside, isTrue);
    expect(await after, isFalse);
  });
}

/// Stands in for the core linked into a phone app: a real server on a real
/// port, which [suspend] takes away as the system does.
class _Core implements MobileCoreService {
  HttpServer? _server;
  int _last = 0;
  int starts = 0;
  bool cannotStart = false;
  bool takesAnotherPort = false;
  bool hangsUp = false;
  Future<void> Function()? beforeStart;

  /// What reached it: method, path and body.
  final asked = <String>[];

  Future<void> suspend() async {
    await _server?.close(force: true);
    _server = null;
  }

  @override
  Future<void> startCore({String? dataDir, int? port}) async {
    await beforeStart?.call();
    if (cannotStart) throw Exception('no core today');
    starts++;
    final server = await HttpServer.bind(
        '127.0.0.1', takesAnotherPort ? 0 : _last,
        shared: true);
    _server = server;
    _last = server.port;
    AgentConfig.desktopPort = server.port;
    server.listen((r) async {
      final body = await utf8.decoder.bind(r).join();
      asked.add('${r.method} ${r.uri.path} $body');
      if (hangsUp) {
        (await r.response.detachSocket(writeHeaders: false)).destroy();
        return;
      }
      r.response.write('{}');
      await r.response.close();
    });
  }

  @override
  Future<bool> isHealthy() async => _server != null;

  @override
  Future<bool> waitForReady(
          {Duration timeout = const Duration(seconds: 10)}) async =>
      _server != null;

  @override
  Future<void> forceStopped() => suspend();

  @override
  Future<void> stopCore() => suspend();

  @override
  CoreService get coreClient => CoreService(baseUrl: 'http://127.0.0.1:1');

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
