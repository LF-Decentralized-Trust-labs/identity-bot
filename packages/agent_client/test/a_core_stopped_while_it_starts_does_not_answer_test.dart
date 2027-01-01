import 'dart:async';
import 'dart:io';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/backend_process_service.dart';
import 'package:agent_client/services/identity_profiles.dart';
import 'package:agent_client/services/profile_scope.dart';
import 'package:agent_client/services/the_core_is_settled.dart';
import 'package:flutter/widgets.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:test/test.dart';

/// On a computer the core is a program of its own. One stopped while it is
/// being started must not come up after the stop has said that nothing answers.
String? _dart() {
  var d = File(Platform.resolvedExecutable).parent;
  final name = Platform.isWindows ? 'dart.exe' : 'dart';
  for (var i = 0; i < 8; i++) {
    for (final at in ['dart-sdk/bin', 'cache/dart-sdk/bin']) {
      final c = File('${d.path}/$at/$name');
      if (c.existsSync()) return c.path;
    }
    d = d.parent;
  }
  return null;
}

void main() {
  final dart = _dart();
  late Directory made;
  late Directory data;

  setUpAll(() async {
    if (dart == null) return;
    WidgetsFlutterBinding.ensureInitialized();
    made = Directory.systemTemp.createTempSync('a_slow_core');
    final bin = '${made.path}/core.exe';
    final built = await Process.run(dart, [
      'compile',
      'exe',
      '--packages=${Directory.current.path}/.dart_tool/package_config.json',
      '-o',
      bin,
      '${Directory.current.path}/test/support/a_core_that_starts_slowly.dart',
    ]);
    expect(built.exitCode, 0, reason: '${built.stdout}${built.stderr}');
    BackendProcessService.backendBinaryForTest = bin;
  });

  tearDownAll(() {
    BackendProcessService.backendBinaryForTest = null;
    if (dart != null) made.deleteSync(recursive: true);
  });

  setUp(() {
    data = Directory.systemTemp.createTempSync('a_slow_core_data');
    BackendProcessService.dataDirOverride = data.path;
  });

  tearDown(() async {
    await BackendProcessService.instance.stop();
    BackendProcessService.dataDirOverride = null;
    AgentConfig.desktopPort = AgentConfig.defaultDesktopPort;
    data.deleteSync(recursive: true);
  });

  Future<bool> comesUp() async {
    for (var i = 0; i < 25; i++) {
      if (File('${data.path}/.port').existsSync()) return true;
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    return false;
  }

  /// How many programs were begun on data under [under], and the ports of those
  /// that still answer, each given time to come up.
  Future<({int begun, List<int> answering})> allBegun(Directory under) async {
    await Future<void>.delayed(const Duration(milliseconds: 2500));
    var begun = 0;
    final answering = <int>[];
    for (final f in under.listSync(recursive: true).whereType<File>()) {
      final name = f.uri.pathSegments.last;
      if (name.startsWith('begun.')) begun++;
      if (!name.startsWith('port.')) continue;
      final port = int.parse(f.readAsStringSync());
      try {
        (await Socket.connect(InternetAddress.loopbackIPv4, port)).destroy();
        answering.add(port);
      } on SocketException {
        // It has ended.
      }
    }
    return (begun: begun, answering: answering);
  }

  final skip = dart == null ? 'no dart executable found beside flutter' : null;

  test('one that nobody stops comes up', () async {
    expect(await BackendProcessService.instance.start(), isTrue);
    expect(await comesUp(), isTrue);
    expect(await BackendProcessService.instance.stop(), isTrue);
  }, skip: skip);

  test('stopped before its program was started', () async {
    final started = BackendProcessService.instance.start();
    expect(await BackendProcessService.instance.stop(), isTrue);
    expect(await started, isFalse);
    expect(await comesUp(), isFalse);
  }, skip: skip);

  test('stopped while its program was coming up', () async {
    final started = BackendProcessService.instance.start();
    while (!File('${data.path}/begun').existsSync()) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(await BackendProcessService.instance.stop(), isTrue);
    expect(await started, isFalse);
    expect(await comesUp(), isFalse);
  }, skip: skip);

  test('stopped while the system was starting its program', () async {
    final started = BackendProcessService.instance.start();
    while (!BackendProcessService.instance.isSpawningForTest) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(await BackendProcessService.instance.stop(), isTrue);
    expect(await started, isFalse);
    expect(await comesUp(), isFalse);
  }, skip: skip);

  test('two starts at once begin one program, and a stop ends it', () async {
    final one = BackendProcessService.instance.start();
    final two = BackendProcessService.instance.start();
    expect(await Future.wait([one, two]), [true, true]);
    expect(await BackendProcessService.instance.stop(), isTrue);
    final all = await allBegun(data);
    expect(all.answering, isEmpty);
    expect(all.begun, 1);
  }, skip: skip);

  test('a stop also gives up a start that waits for another', () async {
    final one = BackendProcessService.instance.start();
    final two = BackendProcessService.instance.start();
    while (!File('${data.path}/begun').existsSync()) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    expect(await BackendProcessService.instance.stop(), isTrue);
    expect(await Future.wait([one, two]), [false, false]);
    expect((await allBegun(data)).answering, isEmpty);
  }, skip: skip);

  test('a core running for one identity is not taken for that of another',
      () async {
    expect(await BackendProcessService.instance.start(), isTrue);
    BackendProcessService.dataDirOverride =
        (Directory('${data.path}/other')..createSync()).path;
    expect(await BackendProcessService.instance.start(), isFalse);
  }, skip: skip);

  group('logging out on a computer', () {
    late Directory root;

    setUp(() async {
      SharedPreferences.setMockInitialValues({});
      ProfileScope.resetCacheForTest();
      TheCoreIsSettled.reset();
      IdentityProfiles.forgetWhatIsQueuedForTest();
      IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {};
      root = Directory.systemTemp.createTempSync('logging_out');
      IdentityProfiles.rootOverride = root.path;
    });

    tearDown(() {
      IdentityProfiles.rootOverride = null;
      BackendProcessService.installationRootForTest = null;
      root.deleteSync(recursive: true);
    });

    /// A core an earlier run left on [dir], and the port it listens on.
    Future<int> leftOn(String dir) async {
      Directory(dir).createSync(recursive: true);
      File('$dir/local-owner-secret').writeAsStringSync('s' * 43);
      final left = await Process.start(dart!, [
        '--packages=${Directory.current.path}/.dart_tool/package_config.json',
        '${Directory.current.path}/test/support/a_leftover_core.dart',
        dir,
      ]);
      addTearDown(() => left.kill(ProcessSignal.sigkill));
      while (!File('$dir/.pid').existsSync()) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
      }
      return int.parse(File('$dir/.port').readAsStringSync());
    }

    /// One that this front end then uses.
    Future<int> oneLeftOn(String dir) async {
      final port = await leftOn(dir);
      expect(await BackendProcessService.instance.useACoreAlreadyRunningHere(),
          isTrue);
      return port;
    }

    Future<bool> listens(int port) async {
      try {
        (await Socket.connect(InternetAddress.loopbackIPv4, port)).destroy();
        return true;
      } on SocketException {
        return false;
      }
    }

    test(
        'ends a core on the data it was started on, which is not the '
        'open profile\'s', () async {
      BackendProcessService.dataDirOverride = null;
      BackendProcessService.installationRootForTest = '${data.path}/app';
      final port = await oneLeftOn('${data.path}/app/data');
      await IdentityProfiles.lockTheOpenOne();
      expect(await listens(port), isFalse);
    }, skip: skip);

    test('does not take a core that answers late for one that stopped',
        () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      BackendProcessService.dataDirOverride = dir;
      final port = await oneLeftOn(dir);
      File('$dir/busy').writeAsStringSync('');
      Object? said;
      try {
        await IdentityProfiles.lockTheOpenOne();
      } catch (e) {
        said = e;
      }
      File('$dir/busy').deleteSync();
      if (said != null) {
        expect(said, isA<TheCoreDidNotStop>());
        await IdentityProfiles.lockTheOpenOne();
      }
      expect(await listens(port), isFalse);
    }, skip: skip);

    test('ends a core that never gets ready, without waiting for it', () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      File('$dir/never').writeAsStringSync('');
      final started = expectLater(
          IdentityProfiles.startTheActiveOne(), throwsA(isA<Exception>()));
      while (!File('$dir/begun').existsSync()) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      await IdentityProfiles.lockTheOpenOne()
          .timeout(const Duration(seconds: 20));
      await started;
      expect(BackendProcessService.instance.isRunning, isFalse);
    }, skip: skip);

    test('no second core is started beside one that answers late', () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      BackendProcessService.dataDirOverride = dir;
      final port = await leftOn(dir);
      File('$dir/busy').writeAsStringSync('');
      expect(await BackendProcessService.instance.start(), isFalse);
      expect(File('$dir/begun').existsSync(), isFalse);
      File('$dir/busy').deleteSync();
      await IdentityProfiles.lockTheOpenOne();
      expect(await listens(port), isFalse);
    }, skip: skip);

    test('ends the core of a profile that is no longer the open one', () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      BackendProcessService.dataDirOverride = dir;
      final port = await oneLeftOn(dir);
      BackendProcessService.dataDirOverride =
          (Directory('${root.path}/other')..createSync()).path;
      await ProfileScope.setActive('0123456789abcdef0123456789abcdef');
      await IdentityProfiles.lockTheOpenOne();
      expect(await listens(port), isFalse);
    }, skip: skip);

    test(
        'ends one left by another identity that could not be ended when this '
        'one was opened', () async {
      BackendProcessService.dataDirOverride = null;
      BackendProcessService.installationRootForTest = '${data.path}/app';
      final left = await IdentityProfiles.dataDirectoryForActive();
      final port = await leftOn(left);
      File('$left/busy').writeAsStringSync('');
      await IdentityProfiles.openAfterAuthenticating('abcdefabcdef');
      File('$left/busy').deleteSync();
      expect(await listens(port), isTrue, reason: 'it was busy then');
      await IdentityProfiles.lockTheOpenOne();
      expect(await listens(port), isFalse);
    }, skip: skip);

    for (final ours in [true, false]) {
      test(
          'a start asked for while a core '
          '${ours ? 'of this front end' : 'left by an earlier run'} is being '
          'ended does not count that one as started', () async {
        final dir = await IdentityProfiles.dataDirectoryForActive();
        BackendProcessService.dataDirOverride = dir;
        if (ours) {
          expect(await BackendProcessService.instance.start(), isTrue);
        } else {
          await oneLeftOn(dir);
        }
        final stopped = BackendProcessService.instance.stop();
        final started = await BackendProcessService.instance.start();
        expect(await stopped, isTrue);
        // One that began a core of its own once the other had ended may say so.
        if (started) {
          expect(await listens(int.parse(File('$dir/.port').readAsStringSync())),
              isTrue);
        }
      }, skip: skip);
    }

    test('leaves nothing of two starts at once', () async {
      await Future.wait([
        IdentityProfiles.startTheActiveOne(),
        IdentityProfiles.startTheActiveOne(),
      ]);
      await IdentityProfiles.lockTheOpenOne();
      expect((await allBegun(root)).answering, isEmpty);
    }, skip: skip);

    test('leaves nothing of two switches at once', () async {
      // Either may be given up for the other.
      Future<void> open(String id) =>
          TheCoreIsSettled.during(() => IdentityProfiles.switchTo(id))
              .then<void>((_) {}, onError: (_) {});
      await Future.wait([open('abcdefabcdef'), open('bbbbbbbbbbbb')]);
      expect(BackendProcessService.instance.isRunning, isTrue);
      await IdentityProfiles.lockTheOpenOne();
      expect((await allBegun(root)).answering, isEmpty);
    }, skip: skip);

    for (final held in [true, false]) {
      test(
          'an identity opened while another is starting can sign'
          '${held ? '' : ', with nothing around that start holding requests'}',
          () async {
        final dir = await IdentityProfiles.dataDirectoryForActive();
        final started = (held
                ? TheCoreIsSettled.during(IdentityProfiles.startTheActiveOne)
                : IdentityProfiles.startTheActiveOne())
            .then<void>((_) {}, onError: (_) {});
        while (!File('$dir/begun').existsSync()) {
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        expect(await IdentityProfiles.openAfterAuthenticating('abcdefabcdef'),
            isTrue);
        await started;
        expect(BackendProcessService.instance.isRunning, isTrue);
        expect(TheCoreIsSettled.worked, isTrue);
      }, skip: skip);
    }

    test('waits out a start that had not begun its program yet', () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      final there = Completer<void>();
      final mayGoOn = Completer<void>();
      IdentityProfiles.justBeforeAStart = () {
        there.complete();
        return mayGoOn.future;
      };
      addTearDown(() => IdentityProfiles.justBeforeAStart = null);
      final started = IdentityProfiles.startTheActiveOne()
          .then<void>((_) {}, onError: (_) {});
      await there.future;
      final out = IdentityProfiles.lockTheOpenOne();
      // The first stop finds nothing to end.
      await Future.any(
          [out, Future<void>.delayed(const Duration(milliseconds: 500))]);
      mayGoOn.complete();
      await out;
      await started;
      expect(BackendProcessService.instance.isRunning, isFalse);
      expect(File('$dir/.port').existsSync(), isFalse);
    }, skip: skip);

    test('says that it did not end a core beside the .pid of an earlier one',
        () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      BackendProcessService.dataDirOverride = dir;
      final port = await leftOn(dir);
      File('$dir/.pid').writeAsStringSync('999999');
      await expectLater(
          IdentityProfiles.lockTheOpenOne(), throwsA(isA<TheCoreDidNotStop>()));
      expect(await listens(port), isTrue);
    }, skip: skip);

    test('does not take a busy core without a .pid for one that stopped',
        () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      BackendProcessService.dataDirOverride = dir;
      final port = await leftOn(dir);
      File('$dir/.pid').deleteSync();
      File('$dir/busy').writeAsStringSync('');
      await expectLater(
          IdentityProfiles.lockTheOpenOne(), throwsA(isA<TheCoreDidNotStop>()));
      File('$dir/busy').deleteSync();
      await IdentityProfiles.lockTheOpenOne();
      expect(await listens(port), isFalse);
    }, skip: skip);

    test('says that it did not end a busy core beside the .pid of an earlier one',
        () async {
      final dir = await IdentityProfiles.dataDirectoryForActive();
      BackendProcessService.dataDirOverride = dir;
      final port = await leftOn(dir);
      File('$dir/.pid').writeAsStringSync('999999');
      File('$dir/busy').writeAsStringSync('');
      await expectLater(
          IdentityProfiles.lockTheOpenOne(), throwsA(isA<TheCoreDidNotStop>()));
      expect(await listens(port), isTrue);
    }, skip: skip);

    for (final answers in [true, false]) {
      test(
          'leaves another program on the port alone, and '
          '${answers ? 'is done where it answers' : 'says that it could not '
              'tell where it says nothing'}', () async {
        final dir = await IdentityProfiles.dataDirectoryForActive();
        BackendProcessService.dataDirOverride = dir;
        final other = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
        addTearDown(() => other.close(force: true));
        other.listen((r) {
          if (answers) r.response.close();
        });
        File('$dir/local-owner-secret').writeAsStringSync('s' * 43);
        File('$dir/.port').writeAsStringSync('${other.port}');
        // The core of an earlier run, long gone.
        File('$dir/.pid').writeAsStringSync('999999');
        final out = IdentityProfiles.lockTheOpenOne();
        await (answers
            ? out
            : expectLater(out, throwsA(isA<TheCoreDidNotStop>())));
        expect(await listens(other.port), isTrue, reason: 'it is left alone');
      }, skip: skip);
    }
  });
}
