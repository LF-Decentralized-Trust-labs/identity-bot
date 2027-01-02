import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:agent_client/crypto/keys.dart';
import 'package:agent_client/services/key_math.dart';
import 'package:agent_client/services/the_identity_this_device_holds.dart';
import 'package:agent_client/services/the_key_state_this_device_reads.dart';
import 'package:agent_client/services/the_key_events_this_device_makes.dart';
import 'package:agent_client/services/the_witnesses_of_this_devices_events.dart';
import 'package:ed25519_edwards/ed25519_edwards.dart' as ed;
import 'package:http/http.dart' as http;
import 'package:test/test.dart';

import 'a_temporary_folder.dart';
import 'a_witness.dart';
import 'the_core.dart';

/// The secret a test's core is started with, as an app hands it the core it
/// starts.
const ownerSecret = 'a-secret-only-this-test-and-its-core-know';

/// The client an app reaches its core through, with the ways a core can
/// mislead it set on it.
class ACoreThatMisleads extends http.BaseClient {
  ACoreThatMisleads(this._inner);
  final http.Client _inner;

  /// The next commit is not sent to the core, and is answered with this
  /// status and refusal code instead.
  (int, String)? answerTheNextCommit;

  /// The next commit is sent, and its answer replaced with this one.
  (int, String)? replaceTheNextCommitsAnswer;

  /// The next commit reaches the core and its answer is lost, as when the
  /// connection drops after the core has the request.
  bool loseTheNextCommitsAnswer = false;

  /// Counts down one per commit; the commit that brings it to zero has its
  /// answer lost, as [loseTheNextCommitsAnswer] does for the next one.
  int? loseTheAnswerToCommitsAfter;

  /// Every commit is answered `202 waiting_for_signatures`, without reaching
  /// the core: it says it holds the event for signers that are not coming, and
  /// adds nothing.
  bool holdEveryCommit = false;

  /// Rewrites the body of a prepare request before the core sees it, so the
  /// core prepares another event than the one asked for; null leaves it as it
  /// was.
  Map<String, Object?>? Function(Map<String, Object?> asked)? alterThePrepare;

  /// The stored bytes the key log serves at these places (index in
  /// `raw_events_b64`) are replaced by these, as a core serving other bytes
  /// than the event it lists would; the listing itself is left as it was.
  final Map<int, String> serveOtherBytesAt = {};

  /// Every request sent through this client, as "METHOD /path".
  final List<String> visited = [];

  /// Paths this client fails on, as a stand-in for a route a signing path must
  /// not read: a request to one throws before it is sent.
  final Set<String> failOn = {};

  /// Rewrites the JSON a path answers with before this client sees it, as a
  /// core would that answers with another document than it was asked to make.
  final Map<String, Map<String, Object?> Function(Map<String, Object?> answer)>
      alterTheAnswerTo = {};

  /// Paths this client answers itself, with this status and error code,
  /// without asking the core.
  final Map<String, (int, String)> answerInstead = {};

  /// How many commits were sent to this client, answered or not.
  int commits = 0;

  /// How many prepares to answer `tip_moved` without asking the core.
  int movePrepares = 0;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    request.headers['X-Local-Owner-Secret'] = ownerSecret;
    final path = request.url.path;
    visited.add('${request.method} $path');
    if (failOn.contains(path)) {
      throw StateError('a route a signing path must not read was read: $path');
    }
    final alter = alterThePrepare;
    if (path == '/api/events/prepare' &&
        alter != null &&
        request is http.Request) {
      final altered =
          alter(Map<String, Object?>.from(jsonDecode(request.body) as Map));
      if (altered != null) request.body = jsonEncode(altered);
    }
    final instead = answerInstead[path];
    if (instead != null) return _answer(instead.$1, instead.$2);
    if (path == '/api/events/commit') commits++;
    if (path == '/api/events/prepare' && movePrepares > 0) {
      movePrepares--;
      return _answer(409, 'tip_moved');
    }
    if (path == '/api/events/commit') {
      if (holdEveryCommit) {
        return http.StreamedResponse(
            Stream.value(utf8.encode(jsonEncode(
                {'status': 'waiting_for_signatures', 's': '1', 'd': 'x'}))),
            202);
      }
      final instead = answerTheNextCommit;
      if (instead != null) {
        answerTheNextCommit = null;
        return _answer(instead.$1, instead.$2);
      }
      final after = loseTheAnswerToCommitsAfter;
      if (after != null) {
        if (after == 0) {
          loseTheAnswerToCommitsAfter = null;
          loseTheNextCommitsAnswer = true;
        } else {
          loseTheAnswerToCommitsAfter = after - 1;
        }
      }
      if (loseTheNextCommitsAnswer) {
        loseTheNextCommitsAnswer = false;
        final res = await _inner.send(request);
        await res.stream.drain<void>();
        throw http.ClientException(
            'the connection dropped before the answer arrived', request.url);
      }
      final replaced = replaceTheNextCommitsAnswer;
      if (replaced != null) {
        replaceTheNextCommitsAnswer = null;
        final res = await _inner.send(request);
        await res.stream.drain<void>();
        return _answer(replaced.$1, replaced.$2);
      }
    }
    final res = await _inner.send(request);
    final rewrite = alterTheAnswerTo[path];
    if (rewrite != null) {
      final body = Map<String, Object?>.from(
          jsonDecode(await res.stream.bytesToString()) as Map);
      return http.StreamedResponse(
          Stream.value(utf8.encode(jsonEncode(rewrite(body)))), res.statusCode);
    }
    if (path == '/api/kel' && serveOtherBytesAt.isNotEmpty) {
      final body = jsonDecode(await res.stream.bytesToString()) as Map;
      final raws = body['raw_events_b64'] as List;
      serveOtherBytesAt.forEach((at, raw) => raws[at] = raw);
      return http.StreamedResponse(
          Stream.value(utf8.encode(jsonEncode(body))), res.statusCode);
    }
    return res;
  }

  static http.StreamedResponse _answer(int status, String code) =>
      http.StreamedResponse(
          Stream.value(utf8.encode(jsonEncode({'error': code, 'code': code}))),
          status);
}

/// The event [body] asks the core at [base] to prepare, signed by the key
/// [seed] derives at generation [gen]: what another device holding the
/// phrase would make.
Future<SignedCopy> preparedAndSigned(http.Client client, String base,
    KeyMath km, Uint8List seed, int gen, Map<String, Object?> body) async {
  final res = await client.post(Uri.parse('$base/api/events/prepare'),
      headers: const {'Content-Type': 'application/json'},
      body: jsonEncode(body));
  final raw = (jsonDecode(res.body) as Map)['raw_b64'] as String;
  final sig = ed.sign(
      ed.newKeyFromSeed(KeyManager.signingSeed(seed, index: gen)),
      base64Decode(raw));
  return SignedCopy(raw, [await km.signatureByTheOnlyKey(sig)]);
}

/// An interaction of [aid] after [after], prepared by the core and signed by
/// the key [seed] derives at generation [gen].
Future<SignedCopy> signedInteraction(
        http.Client client,
        String base,
        KeyMath km,
        Uint8List seed,
        String aid,
        int gen,
        Place after,
        List<Object?> anchors) =>
    preparedAndSigned(client, base, km, seed, gen, {
      'aid': aid,
      't': 'ixn',
      'a': anchors,
      'after': {'s': after.sn.toRadixString(16), 'd': after.digest},
    });

/// Hands [seed], the seed a recovery phrase makes, to the core at [base] as
/// its root seed, as a front end does before it founds: the core records a
/// founding only where the root seed it holds makes the founding's key. The
/// same seed handed again changes nothing.
Future<void> handTheSeedTo(String base, Uint8List seed) async {
  final res = await http.post(Uri.parse('$base/api/keystore/root-seed'),
      headers: const {
        'Content-Type': 'application/json',
        'X-Local-Owner-Secret': ownerSecret
      },
      body: jsonEncode({'seed_b64': base64Encode(seed)}));
  expect(res.statusCode, anyOf(200, 201), reason: res.body);
}

/// Builds the tool that commits an event to a stopped core's data as a build
/// before the seed rule did, and returns its path: the core's own test binary
/// for its server package, which holds that tool as a test
/// (`TestCommitAsABuildBeforeTheSeedRuleDid`). A development build, so it reads
/// a root seed a development core stored.
Future<String> buildTheEarlierBuildsCommit() async {
  final dir = await aTemporaryFolder('earlier-build-commit');
  final bin = '${dir.path}/server.test${Platform.isWindows ? '.exe' : ''}';
  final built = await Process.run(
      'go',
      [
        'test',
        '-c',
        '-ldflags',
        '-X identity-agent-core/buildmode.rawMode=dev',
        '-o',
        bin,
        './server'
      ],
      environment: {'GOTMPDIR': dir.path},
      workingDirectory: '../../identity-agent-core');
  if (built.exitCode != 0) {
    fail('the tool could not be built for this test: ${built.stderr}');
  }
  return bin;
}

/// Commits the signed event to the data in [data] as a build before the seed
/// rule did: that build kept any event that was signed, so a device it left
/// can hold an identity, or a rotation, whose keys its root seed does not
/// derive. This build's core refuses both, so a test of what this client does
/// with such a device has it made by [tool] ([buildTheEarlierBuildsCommit]).
/// The core that owns [data] must not be running.
Future<void> commitAsAnEarlierBuildDid(
    String tool, Directory data, String rawB64, List<String> sigs) async {
  final r = await Process.run(
      tool,
      [
        '-test.run',
        r'^TestCommitAsABuildBeforeTheSeedRuleDid$',
        '-test.count=1',
        '-test.v'
      ],
      environment: {
        ...Platform.environment,
        'IDENTITY_AGENT_TEST_EARLIER_BUILD_DIR': data.path,
        'IDENTITY_AGENT_TEST_EARLIER_BUILD_EVENT':
            jsonEncode({'raw_b64': rawB64, 'sigs': sigs}),
      },
      workingDirectory: '../../identity-agent-core/server');
  if (r.exitCode != 0 ||
      !'${r.stdout}'
          .contains('--- PASS: TestCommitAsABuildBeforeTheSeedRuleDid')) {
    fail('the event was not committed as an earlier build did: '
        '${r.stdout}\n${r.stderr}');
  }
}

/// Whether [res] is the core refusing an event because its root seed does not
/// derive the event's keys.
bool refusedAsNotTheSeedsKey(http.Response res) {
  try {
    return res.statusCode == 409 &&
        (jsonDecode(res.body) as Map)['code'] == 'seed_does_not_make_this_key';
  } catch (_) {
    return false;
  }
}

/// Commits a signed event to the core at [base] directly, and answers with
/// the core's answer whatever it is.
Future<http.Response> askToCommit(
        String base, String rawB64, List<String> sigs) =>
    http.post(Uri.parse('$base/api/events/commit'),
        headers: const {
          'Content-Type': 'application/json',
          'X-Local-Owner-Secret': ownerSecret
        },
        body: jsonEncode({'raw_b64': rawB64, 'sigs': sigs}));

/// Commits a signed event to the core at [base] directly.
Future<void> commitTo(String base, String rawB64, List<String> sigs) async {
  final res = await http.post(Uri.parse('$base/api/events/commit'),
      headers: const {
        'Content-Type': 'application/json',
        'X-Local-Owner-Secret': ownerSecret
      },
      body: jsonEncode({'raw_b64': rawB64, 'sigs': sigs}));
  expect(res.statusCode, anyOf(200, 201), reason: res.body);
}

/// Another core, for an identity of its own.
class ACore {
  ACore(this._process, this.base, this.client, this._km, this.logs,
      [this.dataDir]);
  final Process _process;

  /// Where this core keeps its data.
  final Directory? dataDir;

  /// Everything the core wrote to its standard output and error.
  final StringBuffer logs;
  final String base;
  final ACoreThatMisleads client;
  final KeyMath _km;

  /// The key arithmetic this core's tests use.
  KeyMath get km => _km;
  TheKeyEventsThisDeviceMakes makes(TheWitnessesOfThisDevicesEvents w) =>
      TheKeyEventsThisDeviceMakes(client, base, _km, witnesses: w);

  /// An identity's key events as a device that keeps its own record makes them
  /// and reads the key state from it, as an app does: after a restart the
  /// record and the key state are read again from what was stored.
  TheKeyEventsThisDeviceMakes makesReadingTheKeyState(Uint8List seed,
          {KeyMath? keyMath}) =>
      TheKeyEventsThisDeviceMakes(client, base, keyMath ?? _km,
          held: TheIdentityThisDeviceHolds(),
          readTheKeyState: (_) async =>
              (await TheKeyStateThisDeviceReads(client, keyMath ?? _km, base)
                      .read(seed))
                  .now);

  /// Stops the core, returning once it has exited and let go of [dataDir].
  Future<void> close() => stopTheCore(_process);
}

/// Another core, which proposes [witnesses] (at the addresses they are
/// reached at) to the identities it founds, as a core with those witnesses in
/// its registry does, and none by default: the registry that ships with the
/// core names witnesses on the internet, which a test does not reach. A core
/// confirms who answers at an address before it proposes it. Its data is kept in
/// [dataDir], or in a temporary folder that goes when the test ends, once the
/// core has stopped.
Future<ACore> anotherCore(String bin, KeyMath km,
    {Directory? dataDir, List<AWitness> witnesses = const []}) async {
  final data = dataDir ?? await aTemporaryFolder('core-data');
  {
    // The operator's own registry file, which replaces the shipped entry of
    // the same id (and with it the shipped witnesses).
    await Directory('${data.path}/providers').create(recursive: true);
    await File('${data.path}/providers/tests.json').writeAsString(jsonEncode({
      'version': 1,
      'providers': [
        {
          'id': 'grapeid.org',
          'operator': 'tests',
          'endpoints': [
            for (final w in witnesses)
              {
                'capability': 'witness',
                'url': w.base.toString().replaceFirst(RegExp(r'/$'), ''),
                'aid': w.aid
              }
          ]
        }
      ]
    }));
  }
  final core =
      await startTheCore(bin, dataDir: data.path, ownerSecret: ownerSecret);
  final client = ACoreThatMisleads(http.Client());
  if (witnesses.length > 1) {
    // A core names ONE witness endpoint from its registry for a new identity
    // (ADR-031); several come only from the owner's own witness contacts,
    // which a test does not set up. What the app does with a proposal of
    // several is the app's, so the proposal is made here.
    client.alterTheAnswerTo['/api/events/witnesses-for-a-founding'] =
        (_) => proposalOf(witnesses);
  }
  return ACore(core.process, core.base, client, km, core.logs, data);
}

/// What a core proposes for a founding when it names [witnesses]: each one's
/// key and address, and a majority of them as the threshold.
Map<String, Object?> proposalOf(List<AWitness> witnesses) => {
      'witnesses': [
        for (final w in witnesses) {'aid': w.aid, 'address': w.base.toString()}
      ],
      'toad': witnesses.length ~/ 2 + 1,
    };

/// Commits the signed event to [core], and returns the core that now holds
/// it. Where this build's core refuses the event because its root seed does
/// not derive the event's keys, the event is one only an earlier build kept:
/// the core is stopped, the event is committed to its data as that build did
/// ([commitAsAnEarlierBuildDid]), and a core is started on the same data.
Future<ACore> committedAsSomeBuildDid(ACore core, String bin, KeyMath km,
    String tool, String rawB64, List<String> sigs) async {
  final res = await askToCommit(core.base, rawB64, sigs);
  if (!refusedAsNotTheSeedsKey(res)) {
    expect(res.statusCode, anyOf(200, 201), reason: res.body);
    return core;
  }
  final data = core.dataDir!;
  await core.close();
  await commitAsAnEarlierBuildDid(tool, data, rawB64, sigs);
  return anotherCore(bin, km, dataDir: data);
}

/// Leaves the events of [aid] at [sns] in the core's data in [data] as an
/// earlier version left them: without a signature, and marked, as the upgrade
/// marks them. The core is not running while this is done.
Future<void> leaveUnsigned(Directory data, String aid, List<int> sns) async {
  final r = await Process.run('python3', [
    '-I',
    '-c',
    'import sqlite3,sys\n'
        'db=sqlite3.connect(sys.argv[1] + "/identity.db")\n'
        'for sn in sys.argv[3:]:\n'
        '    n=db.execute("UPDATE kel SET cesr_signature=\'\', signatures=\'\', '
        'unsigned_at_upgrade=1 WHERE aid=? AND seq_num=?", (sys.argv[2], int(sn))).rowcount\n'
        '    assert n==1, n\n'
        'db.commit()\n',
    data.path,
    aid,
    for (final sn in sns) '$sn',
  ]);
  if (r.exitCode != 0) fail('could not leave the events unsigned: ${r.stderr}');
}
