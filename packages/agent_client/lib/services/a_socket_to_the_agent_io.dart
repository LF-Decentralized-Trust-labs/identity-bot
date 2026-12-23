import 'dart:io' show WebSocket;

import 'package:web_socket_channel/io.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

import 'the_core_in_this_app.dart';
import 'the_owner_at_this_computer.dart';

/// Opens a websocket to [uri], carrying the local owner secret when [uri] is
/// the core on this computer that proved it holds it, and nothing otherwise.
/// To the core inside this app it is opened only once that has proved itself;
/// otherwise the channel fails as it does when nothing answers.
WebSocketChannel connectToTheAgent(Uri uri) => IOWebSocketChannel(_open(uri));

Future<WebSocket> _open(Uri uri) async {
  final asked = _asARequest(uri);
  if (TheCoreInThisApp.isAt(asked)) {
    final now = TheCoreInThisApp.whereItIsNow(asked);
    if (!await TheCoreInThisApp.provesItself(now)) {
      throw TheCoreInThisAppDidNotAnswer(now);
    }
    uri = uri.replace(host: now.host, port: now.port);
  } else if (LocalOwnerSecret.isWhereItProvedItself(asked)) {
    await LocalOwnerSecret.provesItselfAt(asked);
  }
  return WebSocket.connect('$uri', headers: headersForSocket(uri));
}

/// The headers a socket to [uri] carries.
Map<String, String> headersForSocket(Uri uri) =>
    LocalOwnerSecret.headersFor(_asARequest(uri));

Uri _asARequest(Uri uri) =>
    uri.replace(scheme: uri.scheme == 'wss' ? 'https' : 'http');
