// A controller asks the Identity Agent it drives for the owner's copy of the
// backup, and is given either the archive, in a file written as it arrives,
// or the plain reason it was refused. These answers are the shapes the core
// writes.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:agent_client/crypto/blake3_in_pieces.dart';
import 'package:agent_client/crypto/owner_signature.dart';
import 'package:agent_client/services/backup_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Blake3-256 of 'IAB1 sealed bytes' in qb64, as the core's Blake3QB64 writes it.
const digestOfArchive = 'EOB4ezOZ_zHEuHjgGRMq63l8Swo7gRt0h3no2earNLrt';

void main() {
  late Directory folder;
  setUp(() => folder = Directory.systemTemp.createTempSync('owners-copy-'));
  tearDown(() => folder.deleteSync(recursive: true));

  List<String> inTheFolder() => [
        for (final f in folder.listSync())
          f.path.substring(f.path.lastIndexOf(Platform.pathSeparator) + 1)
      ];

  test('the archive arrives in a file, with its name, length and digest',
      () async {
    final archive = Uint8List.fromList(utf8.encode('IAB1 sealed bytes'));
    late http.Request sent;
    final copy = await BackupService.bringOwnersCopy(
      into: folder.path,
      client: MockClient((req) async {
        sent = req;
        return http.Response.bytes(archive, 200, headers: {
          'content-type': 'application/octet-stream',
          'content-disposition':
              'attachment; filename="backup-20261130-120000.iab"',
          'content-length': '${archive.length}',
          'x-archive-digest': digestOfArchive,
        });
      }),
    );

    expect(sent.method, 'POST');
    expect(sent.url.path, '/api/backup/owners-copy');
    expect(sent.bodyBytes, isEmpty,
        reason: 'nothing says a person asked unless one did');
    expect(copy.refusal, isNull);
    expect(File(copy.path!).readAsBytesSync(), archive);
    expect(copy.size, archive.length);
    expect(copy.name, 'backup-20261130-120000.iab');
    expect(copy.digest, digestOfArchive);
    expect(inTheFolder().single, startsWith(BackupService.arrivingPrefix),
        reason: 'it has no name of its own until whoever asked gives it one');
  });

  test('that a person asked is said in the body, which is what is signed',
      () async {
    final archive = Uint8List.fromList(utf8.encode('IAB1 sealed bytes'));
    late http.Request sent;
    await BackupService.bringOwnersCopy(
      into: folder.path,
      askedByAPerson: true,
      client: MockClient((req) async {
        sent = req;
        return http.Response.bytes(archive, 200, headers: {
          'content-length': '${archive.length}',
          'x-archive-digest': digestOfArchive,
        });
      }),
    );
    expect(jsonDecode(sent.body), {'asked': 'by-a-person'});
  });

  test('an archive is written as it arrives and never held whole', () async {
    // Sixty-four pieces of 64 KiB. Before each piece after the first is
    // given, every piece before it is already in the file: nothing waits in
    // memory for the last one.
    const pieces = 64;
    const pieceLength = 64 << 10;
    Uint8List piece(int i) => Uint8List(pieceLength)
      ..fillRange(0, pieceLength, i + 1)
      ..[0] = 0x49;
    final digest = Blake3InPieces();
    for (var i = 0; i < pieces; i++) {
      digest.add(piece(i));
    }
    final wholeDigest = digest.qb64();

    final onDiskBeforeEach = <int>[];
    Stream<List<int>> arriving() async* {
      for (var i = 0; i < pieces; i++) {
        final part = folder
            .listSync()
            .whereType<File>()
            .where((f) => f.path.contains(BackupService.arrivingPrefix));
        onDiskBeforeEach.add(part.isEmpty ? 0 : part.single.lengthSync());
        yield piece(i);
      }
    }

    final copy = await BackupService.bringOwnersCopy(
      into: folder.path,
      client: MockClient.streaming((req, body) async => http.StreamedResponse(
              arriving(), 200,
              contentLength: pieces * pieceLength,
              headers: {
                'content-length': '${pieces * pieceLength}',
                'x-archive-digest': wholeDigest,
              })),
    );

    expect(copy.refusal, isNull);
    expect(copy.size, pieces * pieceLength);
    for (var i = 1; i < pieces; i++) {
      expect(onDiskBeforeEach[i], i * pieceLength,
          reason:
              'piece $i was given before the pieces before it were written');
    }
    // The digest computed a piece at a time is the digest of the whole.
    expect(OwnerSignature.blake3QB64(File(copy.path!).readAsBytesSync()),
        wholeDigest);
  });

  test('a download cut short, or not the bytes named, leaves no file',
      () async {
    final archive = Uint8List.fromList(utf8.encode('IAB1 sealed bytes'));
    Future<OwnersCopy> arriving(
            Uint8List body, String? length, String digest) =>
        BackupService.bringOwnersCopy(
          into: folder.path,
          client: MockClient.streaming((req, _) async =>
              http.StreamedResponse(Stream.value(body), 200, headers: {
                if (length != null) 'content-length': length,
                'x-archive-digest': digest,
              })),
        );
    // A copy kept here before is not touched by one that does not arrive.
    final kept = File('${folder.path}${Platform.pathSeparator}kept.iab')
      ..writeAsBytesSync(archive);

    final cut = await arriving(Uint8List.sublistView(archive, 0, 8),
        '${archive.length}', digestOfArchive);
    expect(cut.path, isNull);
    expect(cut.refusal, contains('did not arrive whole'));

    final other = Uint8List.fromList(utf8.encode('IAB1 sealed bytez'));
    final swapped = await arriving(other, '${other.length}', digestOfArchive);
    expect(swapped.path, isNull);
    expect(swapped.refusal, contains('did not arrive whole'));

    final longer = Uint8List.fromList([...archive, 0]);
    final more = await arriving(longer, '${archive.length}', digestOfArchive);
    expect(more.refusal, contains('did not arrive whole'));

    final unnamed = await arriving(archive, '${archive.length}', '');
    expect(unnamed.refusal, contains('did not arrive whole'));

    final noLength = await arriving(archive, null, digestOfArchive);
    expect(noLength.refusal, contains('did not arrive whole'));

    expect(inTheFolder(), ['kept.iab']);
    expect(kept.readAsBytesSync(), archive);
  });

  test('a line that fails part way leaves no file, and the next try arrives',
      () async {
    final archive = Uint8List.fromList(utf8.encode('IAB1 sealed bytes'));
    Stream<List<int>> failing() async* {
      yield Uint8List.sublistView(archive, 0, 8);
      throw http.ClientException('Connection closed while receiving data');
    }

    final failed = await BackupService.bringOwnersCopy(
      into: folder.path,
      client: MockClient.streaming(
          (req, _) async => http.StreamedResponse(failing(), 200, headers: {
                'content-length': '${archive.length}',
                'x-archive-digest': digestOfArchive,
              })),
    );
    expect(failed.refusal, contains('did not arrive whole'));
    expect(inTheFolder(), isEmpty);

    // What a try that was stopped outright left is removed by the next.
    // It was last written to longer ago than a line may be silent.
    File('${folder.path}${Platform.pathSeparator}'
        '${BackupService.arrivingPrefix}1.part')
      ..writeAsBytesSync([1, 2, 3])
      ..setLastModifiedSync(
          DateTime.now().subtract(const Duration(minutes: 10)));
    final next = await BackupService.bringOwnersCopy(
      into: folder.path,
      client:
          MockClient((req) async => http.Response.bytes(archive, 200, headers: {
                'content-length': '${archive.length}',
                'x-archive-digest': digestOfArchive,
              })),
    );
    expect(next.refusal, isNull);
    expect(inTheFolder(), hasLength(1));
    expect(File(next.path!).readAsBytesSync(), archive);
  });

  test('a refusal is the reason a person reads, with its code, and no file',
      () async {
    const reason = "this backup can only be saved from the owner's own device";
    final copy = await BackupService.bringOwnersCopy(
      into: folder.path,
      client: MockClient((req) async => http.Response(
          jsonEncode({
            'error': reason,
            'details': 'it has a way in other than an owner'
          }),
          409)),
    );

    expect(copy.path, isNull);
    expect(copy.refusal, reason);
    expect(copy.refusalCode, isEmpty);
    expect(copy.refusalDetails, 'it has a way in other than an owner');

    final noRoom = await BackupService.bringOwnersCopy(
      into: folder.path,
      client: MockClient((req) async => http.Response(
          jsonEncode({
            'error': 'there is not enough room to make this backup',
            'details': 'a copy needs 400000000 bytes and 1000 are free',
            'code': 'no_room_for_a_copy'
          }),
          409)),
    );
    expect(noRoom.refusalCode, OwnersCopy.noRoomForACopy);
    expect(noRoom.refusalDetails, contains('400000000'));
    expect(inTheFolder(), isEmpty);
  });

  test('any other failure is an error, never an empty copy', () async {
    await expectLater(
      BackupService.bringOwnersCopy(
          into: folder.path,
          client:
              MockClient((req) async => http.Response('{"error":"no"}', 500))),
      throwsException,
    );
  });

  test('status says what became of the owners\' copy', () {
    final status = BackupStatus.fromJson({
      'enabled': true,
      'health': 'green',
      'owners_copy': {
        'last_handed_over_at': '2026-12-20T10:00:00Z',
        'last_failed_at': '2026-12-22T10:00:00Z',
        'last_failure': 'a copy needs 400000000 bytes and 1000 are free',
        'last_failure_code': 'no_room_for_a_copy',
      },
      'did_not_finish': [
        {
          'kind': 'owners_copy',
          'began_at': '2026-12-22T09:00:00Z',
          'times': 3,
          'next_try_at': '2026-12-22T09:40:00Z'
        }
      ],
      'copy_on_device_has_no_room': {
        'at': '2026-12-22T08:00:00Z',
        'needed_bytes': 700000000,
        'free_bytes': 5000
      },
    });
    expect(status.ownersCopy!.handedOverAt, '2026-12-20T10:00:00Z');
    expect(status.ownersCopy!.failureCode, OwnersCopy.noRoomForACopy);
    expect(status.didNotFinish.single.kind, 'owners_copy');
    expect(status.didNotFinish.single.times, 3);
    expect(status.didNotFinish.single.nextTryAt, '2026-12-22T09:40:00Z');
    expect(status.copyOnDeviceHasNoRoom!.neededBytes, 700000000);

    final quiet = BackupStatus.fromJson({'enabled': true, 'health': 'green'});
    expect(quiet.ownersCopy, isNull);
    expect(quiet.didNotFinish, isEmpty);
    expect(quiet.copyOnDeviceHasNoRoom, isNull);
  });
  group('a line that goes silent, and two askings at once', () {
    final archive = Uint8List.fromList(List.generate(4096, (i) => i % 251));
    final digest = (Blake3InPieces()..add(Uint8List.fromList(archive))).qb64();
    final silentFor = BackupService.aLineMayBeSilentFor;
    final answerIn = BackupService.anAnswerMayTake;
    tearDown(() {
      BackupService.aLineMayBeSilentFor = silentFor;
      BackupService.anAnswerMayTake = answerIn;
    });

    test('a line silent for longer than it may be is given up on', () async {
      BackupService.aLineMayBeSilentFor = const Duration(milliseconds: 300);
      // A piece, and then nothing more.
      final line = StreamController<List<int>>();
      line.add(archive.sublist(0, 100));

      final copy = await BackupService.bringOwnersCopy(
        into: folder.path,
        client: MockClient.streaming(
            (req, _) async => http.StreamedResponse(line.stream, 200, headers: {
                  'content-length': '${archive.length}',
                  'x-archive-digest': digest,
                })),
      ).timeout(const Duration(seconds: 20),
          onTimeout: () => fail('a silent line was waited on without end'));
      expect(copy.refusal, contains('did not arrive whole'));
      expect(inTheFolder(), isEmpty);
    });

    test('an Identity Agent that never answers is given up on', () async {
      BackupService.anAnswerMayTake = const Duration(milliseconds: 300);
      final never = Completer<http.StreamedResponse>();
      final copy = await BackupService.bringOwnersCopy(
        into: folder.path,
        client: MockClient.streaming((req, _) => never.future),
      ).timeout(const Duration(seconds: 20),
          onTimeout: () => fail('an answer was waited for without end'));
      expect(copy.refusal, contains('did not answer'));
      expect(inTheFolder(), isEmpty);
    });

    test('a second asking does not take away the file the first arrives in',
        () async {
      final theRest = Completer<void>();
      Stream<List<int>> slowly() async* {
        yield archive.sublist(0, 100);
        await theRest.future;
        yield archive.sublist(100);
      }

      http.StreamedResponse answer(Stream<List<int>> body) =>
          http.StreamedResponse(body, 200, headers: {
            'content-length': '${archive.length}',
            'x-archive-digest': digest,
          });
      final first = BackupService.bringOwnersCopy(
        into: folder.path,
        client: MockClient.streaming((req, _) async => answer(slowly())),
      );
      // The first is part way.
      while (inTheFolder().isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
      final second = await BackupService.bringOwnersCopy(
        into: folder.path,
        client: MockClient.streaming(
            (req, _) async => answer(Stream.value(archive))),
      );
      theRest.complete();
      final one = await first;
      expect(second.refusal, isNull);
      expect(one.refusal, isNull);
      expect(File(one.path!).readAsBytesSync(), archive,
          reason: 'the first was answered as arrived, so its file is there');
      expect(File(second.path!).readAsBytesSync(), archive);
    });
  });
}
