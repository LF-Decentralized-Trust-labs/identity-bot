// A stand-in for the core a desktop front end starts as a program of its own. It
// takes a second to come up, then answers /api/health and proves it holds the
// secret it was given, as the real one does. With a file `never` in its data
// directory it never comes up. Each run leaves `begun.<pid>` and `port.<pid>`
// there, so a test can look for every one of them. Compiled and run by a test.
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';

Future<void> main() async {
  final dir = Platform.environment['AGENT_DATA_DIR']!;
  final secret =
      Platform.environment['IDENTITY_AGENT_LOCAL_OWNER_SECRET'] ?? '';
  File('$dir/begun').writeAsStringSync('$pid');
  File('$dir/begun.$pid').writeAsStringSync('');
  await Future<void>.delayed(
      Duration(seconds: File('$dir/never').existsSync() ? 40 : 1));
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  File('$dir/local-owner-secret').writeAsStringSync(secret);
  File('$dir/.pid').writeAsStringSync('$pid');
  File('$dir/.port').writeAsStringSync('${server.port}');
  File('$dir/port.$pid').writeAsStringSync('${server.port}');
  // Never left behind by a test that failed.
  Future<void>.delayed(const Duration(seconds: 40), () => exit(0));
  await for (final req in server) {
    if (req.uri.path == '/api/local-owner/proof') {
      final nonce = req.uri.queryParameters['nonce'] ?? '';
      final mac = Hmac(sha256, utf8.encode(secret)).convert(utf8
          .encode('identity-agent local owner proof\n${server.port}\n$nonce'));
      req.response.write(jsonEncode(
          {'proof': base64Url.encode(mac.bytes).replaceAll('=', '')}));
    } else {
      req.response.write('{"ok":true}');
    }
    await req.response.close();
  }
}
