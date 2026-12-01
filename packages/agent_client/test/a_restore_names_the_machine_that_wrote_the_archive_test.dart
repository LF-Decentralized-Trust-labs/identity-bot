import 'dart:convert';

import 'package:agent_client/services/recovery_service.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

// The core's VerifyRequest and StartRequest read expected_writer_key_b64, the
// signing key of the machine that wrote the archive, for the ordinary case of
// restoring onto a machine that has no record of that machine yet. Activate
// already sends it; Verify and Start must send it too, and neither may send
// it when it was not given.
void main() {
  late List<Map<String, dynamic>> sent;
  late RecoveryService svc;

  setUp(() {
    sent = [];
    final client = MockClient((http.Request r) async {
      sent.add(jsonDecode(r.body) as Map<String, dynamic>);
      if (r.url.path.endsWith('/start')) {
        return http.Response(jsonEncode({'id': 's1'}), 201);
      }
      return http.Response(jsonEncode({'valid': true}), 200);
    });
    svc = RecoveryService(baseUrl: 'http://127.0.0.1:1', client: client);
  });

  test('verify sends the writer key of the machine it is told wrote it',
      () async {
    await svc.verify(
        mnemonic: 'm', archiveB64: 'QUJD', expectedWriterKeyB64: 'WRITERKEY');
    expect(sent.single['expected_writer_key_b64'], 'WRITERKEY');
  });

  test('start sends the writer key of the machine it is told wrote it',
      () async {
    await svc.start(
        mnemonic: 'm', archiveB64: 'QUJD', expectedWriterKeyB64: 'WRITERKEY');
    expect(sent.single['expected_writer_key_b64'], 'WRITERKEY');
  });

  test('verify and start send no writer key when none is named', () async {
    await svc.verify(mnemonic: 'm', archiveB64: 'QUJD');
    expect(sent.single.containsKey('expected_writer_key_b64'), isFalse);
    sent.clear();
    await svc.start(mnemonic: 'm', archiveB64: 'QUJD');
    expect(sent.single.containsKey('expected_writer_key_b64'), isFalse);
  });
}
