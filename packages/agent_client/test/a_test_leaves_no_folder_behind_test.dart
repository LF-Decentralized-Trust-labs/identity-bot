import 'dart:io';

import 'package:agent_client/services/key_math.dart';
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

import 'support/a_core_that_misleads.dart';
import 'support/a_temporary_folder.dart';
import 'support/the_core.dart';

void main() {
  group('a core that a test starts and does not stop', () {
    late String bin;
    late KeyMath km;
    late ACore core;

    setUpAll(() async {
      bin = await buildTheCore('no-folder-behind-core', dev: true);
      km = await keyMathOf(bin);
    });

    test('runs, with its data in a folder of its own', () async {
      core = await anotherCore(bin, km);
      expect((await http.get(Uri.parse('${core.base}/api/health'))).statusCode,
          200);
      expect(await core.dataDir!.exists(), isTrue);
    });

    // The test above has ended, and its teardowns have run.
    test('is stopped when that test ends, and its folder is gone', () async {
      await expectLater(
          http.get(Uri.parse('${core.base}/api/health')), throwsA(anything));
      expect(await core.dataDir!.exists(), isFalse);
    });
  });

  test('what a killed run left is removed after a day, and nothing else',
      () async {
    final temp = await aTemporaryFolder('a-temp-of-its-own');
    Future<Directory> folder(String name) async {
      final d =
          await Directory('${temp.path}/$name/inside').create(recursive: true);
      await File('${d.path}/file').writeAsString('');
      return d.parent;
    }

    final left = await folder('agent_client_test.core-data.a1B2c3');
    final others = [
      await folder('core-data.a1B2c3'),
      await folder('agent_client_test'),
      await folder('agent_client_test.a1B2c3'),
      await folder('agent_client_test.core-data.a1B2c3.kept'),
      await folder('my-agent_client_test.core-data.a1B2c3'),
    ];
    final aFile = File('${temp.path}/agent_client_test.a-file.a1B2c3');
    await aFile.writeAsString('');

    await removeWhatKilledRunsLeft(temp,
        now: DateTime.now().add(const Duration(hours: 23)));
    expect(await left.exists(), isTrue, reason: 'it is not a day old');

    await removeWhatKilledRunsLeft(temp,
        now: DateTime.now().add(const Duration(hours: 25)));
    expect(await left.exists(), isFalse);
    for (final other in others) {
      expect(await File('${other.path}/inside/file').exists(), isTrue,
          reason: other.path);
    }
    expect(await aFile.exists(), isTrue);
  });

  test('a link named as one of these folders is not followed, nor removed',
      () async {
    final temp = await aTemporaryFolder('a-temp-of-its-own');
    final elsewhere = await aTemporaryFolder('elsewhere');
    await File('${elsewhere.path}/file').writeAsString('');
    final link = await Link('${temp.path}/agent_client_test.a-link.a1B2c3')
        .create(elsewhere.path);
    await removeWhatKilledRunsLeft(temp,
        now: DateTime.now().add(const Duration(days: 2)));
    expect(await link.exists(), isTrue);
    expect(await File('${elsewhere.path}/file').exists(), isTrue);
  }, testOn: '!windows');
}
