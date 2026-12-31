import 'dart:io';

import 'package:test/test.dart';

/// Begins the name of every folder [aTemporaryFolder] makes.
const _ours = 'agent_client_test.';

/// The whole of such a name: [_ours], the purpose, and what the system adds to
/// make it unique.
final _oneOfOurs = RegExp('^${RegExp.escape(_ours)}'
    r'[a-z0-9-]+\.[A-Za-z0-9-]{6,}$');

/// Makes a temporary folder, removed with everything in it when the test that
/// asked for it ends, passed or failed; asked for in `setUpAll`, when the last
/// test of the file ends. [purpose] (lowercase letters, digits and hyphens) is
/// part of its name.
///
/// Teardowns run last first, so whatever is started in the folder after this,
/// and stopped by a teardown of its own as `startTheCore` does, has stopped
/// before the folder goes. A `tearDown` declared in the file runs later still:
/// it finds the folder gone.
///
/// A run that is killed removes nothing, so the first folder a test file asks
/// for also removes those earlier runs left ([removeWhatKilledRunsLeft]).
Future<Directory> aTemporaryFolder(String purpose) async {
  await _earlierRunsAreCleared;
  final dir = await Directory.systemTemp.createTemp('$_ours$purpose.');
  addTearDown(() => deleteTheDirectory(dir));
  return dir;
}

final Future<void> _earlierRunsAreCleared =
    removeWhatKilledRunsLeft(Directory.systemTemp);

/// Removes the folders directly in [temp] that [aTemporaryFolder] made more
/// than a day before [now]: no run lasts that long. Only a folder whose whole
/// name is one [aTemporaryFolder] gives is touched, never a link. One that
/// cannot be removed, or that another run is removing, is left: it is no
/// reason for a test to fail.
Future<void> removeWhatKilledRunsLeft(Directory temp, {DateTime? now}) async {
  final aDayAgo = (now ?? DateTime.now()).subtract(const Duration(days: 1));
  try {
    await for (final found in temp.list(followLinks: false)) {
      if (found is! Directory) continue;
      final name = found.uri.pathSegments.lastWhere((s) => s.isNotEmpty);
      if (!_oneOfOurs.hasMatch(name)) continue;
      try {
        if ((await found.stat()).modified.isBefore(aDayAgo)) {
          await found.delete(recursive: true);
        }
      } on FileSystemException {
        continue;
      }
    }
  } on FileSystemException {
    return;
  }
}

/// Deletes [dir], a test's temporary directory, with everything in it. Call it
/// only once nothing else can be writing there, such as after `stopTheCore`:
/// then a directory already gone is simply done. One that still exists after
/// a failed delete means something is still writing in it, and fails.
Future<void> deleteTheDirectory(Directory dir) async {
  try {
    await dir.delete(recursive: true);
  } on PathNotFoundException {
    if (await dir.exists()) rethrow;
  }
}
