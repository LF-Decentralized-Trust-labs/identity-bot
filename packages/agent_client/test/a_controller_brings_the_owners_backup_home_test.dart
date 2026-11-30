// A controller asks the Identity Agent it drives for the owner's copy of the
// backup, and is given either the archive's bytes or the plain reason it was
// refused. These answers are the shapes the core writes.

import 'dart:convert';
import 'dart:typed_data';

import 'package:agent_client/services/backup_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Blake3-256 of 'IAB1 sealed bytes' in qb64, as the core's Blake3QB64 writes it.
const digestOfArchive = 'EOB4ezOZ_zHEuHjgGRMq63l8Swo7gRt0h3no2earNLrt';

void main() {
  test('the archive comes back as its own bytes, with its name and digest',
      () async {
    final archive = Uint8List.fromList(utf8.encode('IAB1 sealed bytes'));
    late http.Request sent;
    final copy = await BackupService.bringOwnersCopy(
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
    expect(copy.refusal, isNull);
    expect(copy.bytes, archive);
    expect(copy.name, 'backup-20261130-120000.iab');
    expect(copy.digest, digestOfArchive);
  });

  test('a download cut short, or not the bytes named, is not kept', () async {
    final archive = Uint8List.fromList(utf8.encode('IAB1 sealed bytes'));
    Future<OwnersCopy> arriving(Uint8List body, String length, String digest) =>
        BackupService.bringOwnersCopy(
          client: MockClient(
              (req) async => http.Response.bytes(body, 200, headers: {
                    'content-length': length,
                    'x-archive-digest': digest,
                  })),
        );

    final cut = await arriving(Uint8List.sublistView(archive, 0, 8),
        '${archive.length}', digestOfArchive);
    expect(cut.bytes, isNull);
    expect(cut.refusal, contains('did not arrive whole'));

    final other = Uint8List.fromList(utf8.encode('IAB1 sealed bytez'));
    final swapped = await arriving(other, '${other.length}', digestOfArchive);
    expect(swapped.bytes, isNull);
    expect(swapped.refusal, contains('did not arrive whole'));
  });

  test('a refusal is the reason a person reads, and no bytes', () async {
    const reason = "this backup can only be saved from the owner's own device";
    final copy = await BackupService.bringOwnersCopy(
      client: MockClient((req) async => http.Response(
          jsonEncode({
            'error': reason,
            'details': 'it has a way in other than an owner'
          }),
          409)),
    );

    expect(copy.bytes, isNull);
    expect(copy.refusal, reason);
  });

  test('any other failure is an error, never an empty copy', () async {
    await expectLater(
      BackupService.bringOwnersCopy(
          client:
              MockClient((req) async => http.Response('{"error":"no"}', 500))),
      throwsException,
    );
  });
}
