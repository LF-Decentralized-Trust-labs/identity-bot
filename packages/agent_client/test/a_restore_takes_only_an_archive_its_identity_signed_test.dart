import 'dart:convert';

import 'package:agent_client/services/recovery_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// Every archive is signed by its identity, and the core refuses one without
// that signature on verify, start and activate, with no flag that lets it
// through. So the client names no machine that wrote the archive and sends
// no acceptance of an unsigned one: the core reads neither field. And the
// refusal reaches a screen as itself, with the core's code, so a screen does
// not ask for the words again when the file is what was refused.
const _retired = ['accept_unattributed', 'expected_writer_key_b64'];

http.Response _notSigned(int status) => http.Response(
    jsonEncode({
      'error': 'Verify failed',
      'details': 'this archive is not signed by its identity',
      'code': 'archive_not_signed',
    }),
    status);

RecoveryService _answering(http.Response Function(http.Request) answer) =>
    RecoveryService(
        baseUrl: 'http://127.0.0.1:1',
        client: MockClient((r) async => answer(r)));

void main() {
  group('what the three recovery requests carry', () {
    late Map<String, Map<String, dynamic>> sent;
    late RecoveryService svc;

    setUp(() {
      sent = {};
      svc = _answering((r) {
        sent[r.url.path] = jsonDecode(r.body) as Map<String, dynamic>;
        if (r.url.path.endsWith('/start')) {
          return http.Response(jsonEncode({'id': 's1'}), 201);
        }
        if (r.url.path.endsWith('/activate')) {
          return http.Response(jsonEncode({'id': 's1'}), 200);
        }
        return http.Response(jsonEncode({'valid': true}), 200);
      });
    });

    test(
        'verify, start and activate name no writer and accept nothing unsigned',
        () async {
      await svc.verify(
          mnemonic: 'm',
          archiveB64: 'QUJD',
          passphrase: 'p',
          archiveName: 'a.bak');
      await svc.start(
          mnemonic: 'm',
          archiveB64: 'QUJD',
          passphrase: 'p',
          archiveName: 'a.bak');
      await svc.activate('s1', mnemonic: 'm', passphrase: 'p');

      expect(sent.keys, [
        '/api/recovery/verify',
        '/api/recovery/start',
        '/api/recovery/sessions/s1/activate',
      ]);
      for (final entry in sent.entries) {
        for (final field in _retired) {
          expect(entry.value.containsKey(field), isFalse,
              reason: '${entry.key} sent $field');
        }
      }
      // Each sends exactly what the core still reads.
      const withArchive = {
        'mnemonic',
        'passphrase',
        'archive_b64',
        'archive_name'
      };
      expect(sent['/api/recovery/verify']!.keys.toSet(), withArchive);
      expect(sent['/api/recovery/start']!.keys.toSet(), withArchive);
      expect(sent['/api/recovery/sessions/s1/activate']!.keys.toSet(),
          {'mnemonic', 'passphrase'});
    });

    test('an archive given by its reference carries neither field either',
        () async {
      await svc.verify(mnemonic: 'm', archiveRef: 'ref-1');
      await svc.start(mnemonic: 'm', archiveRef: 'ref-1');
      expect(sent['/api/recovery/verify']!.keys.toSet(),
          {'mnemonic', 'archive_ref'});
      expect(sent['/api/recovery/start']!.keys.toSet(),
          {'mnemonic', 'archive_ref'});
    });
  });

  group('an archive without its identity\'s signature', () {
    Future<void> isRefusedAsNotSigned(Future<Object?> call) async {
      try {
        await call;
        fail('the archive should have been refused');
      } on RecoveryRefusedTheArchive catch (e) {
        expect(e.code, 'archive_not_signed');
        expect(e.code, RecoveryRefusedTheArchive.archiveNotSigned);
        expect(e.reason, 'this archive is not signed by its identity');
        expect('$e', e.reason);
      }
    }

    test('is refused at verify with its code', () async {
      await isRefusedAsNotSigned(_answering((_) => _notSigned(422))
          .verify(mnemonic: 'm', archiveB64: 'QUJD'));
    });

    test('is refused at start with its code', () async {
      await isRefusedAsNotSigned(_answering((_) => _notSigned(422))
          .start(mnemonic: 'm', archiveB64: 'QUJD'));
    });

    test('is refused at activate with its code', () async {
      await isRefusedAsNotSigned(
          _answering((_) => _notSigned(400)).activate('s1', mnemonic: 'm'));
    });
  });

  test('the codes of a refusal about the file are the core\'s own', () {
    expect(RecoveryRefusedTheArchive.codes, {
      'not_an_archive',
      'archive_damaged',
      'archive_newer_than_this_software',
      'header_not_canonical',
      'archive_not_signed',
      'ciphertext_mismatch',
      'content_key_mismatch',
      'not_this_identity',
      'archive_not_in_log',
      'identity_signature_invalid',
      'not_the_machines_key',
    });
  });

  test('a refusal that is not about the file is not thrown as one', () async {
    final svc = _answering((_) => http.Response(
        jsonEncode({
          'error': 'Verify failed',
          'details': 'these words open no key slot',
          'code': 'words_do_not_open',
        }),
        422));
    await expectLater(svc.verify(mnemonic: 'm', archiveB64: 'QUJD'),
        throwsA(isNot(isA<RecoveryRefusedTheArchive>())));
  });
}
