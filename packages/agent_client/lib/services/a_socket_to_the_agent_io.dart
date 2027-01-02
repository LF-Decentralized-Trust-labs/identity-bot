import 'dart:async';
import 'dart:io';

import 'package:web_socket_channel/io.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

import 'the_core_in_this_app.dart';
import 'the_core_is_settled.dart';
import 'the_owner_at_this_computer.dart';

/// Opens a websocket to [uri], carrying the local owner secret when [uri] is
/// the core on this computer that proved it holds it, and nothing otherwise.
/// To the core inside this app it is opened only once that has proved itself;
/// otherwise the channel fails as it does when nothing answers. So it does when
/// the identity it was asked for is no longer the open one. One that is open to
/// this device's core ends when that identity logs out or another is opened.
WebSocketChannel connectToTheAgent(Uri uri) => IOWebSocketChannel(_open(uri));

Future<WebSocket> _open(Uri uri) async {
  final asked = _asARequest(uri);
  final whose = TheCoreIsSettled.whose;
  if (TheCoreInThisApp.isAt(asked)) {
    final now = TheCoreInThisApp.whereItIsNow(asked);
    if (!await TheCoreInThisApp.provesItself(now)) {
      throw TheCoreInThisAppDidNotAnswer(now);
    }
    uri = uri.replace(host: now.host, port: now.port);
  } else if (LocalOwnerSecret.isWhereItProvedItself(asked)) {
    await LocalOwnerSecret.provesItselfAt(asked);
  }
  if (!LocalOwnerSecret.isTheCore(asked)) {
    return WebSocket.connect('$uri', headers: headersForSocket(uri));
  }
  TheCoreInThisApp.refuseUnlessStillOpen(whose, asked);
  return _untilTheIdentityChanges(uri);
}

/// Connects to this device's core, and cuts the connection when the identity
/// changes, also one that is still being made. Cut and not closed: closing waits
/// for the other end, and what it sends meanwhile would still be heard.
Future<WebSocket> _untilTheIdentityChanges(Uri uri) async {
  Socket? connection;
  var changed = false;
  final forget = TheCoreIsSettled.whenItChanges(() {
    changed = true;
    connection?.destroy();
  });
  final client = HttpClient()
    ..findProxy = ((_) => 'DIRECT')
    ..connectionFactory = (url, _, __) async {
      final ConnectionTask<Socket> connecting = url.isScheme('https')
          ? await SecureSocket.startConnect(url.host, url.port)
          : await Socket.startConnect(url.host, url.port);
      unawaited(connecting.socket.then((made) {
        connection = made;
        if (changed) made.destroy();
      }, onError: (_) {}));
      return connecting;
    };
  try {
    final socket = await WebSocket.connect('$uri',
        headers: headersForSocket(uri), customClient: client);
    unawaited(socket.done.then((_) => forget(), onError: (_) => forget()));
    return socket;
  } catch (_) {
    forget();
    rethrow;
  } finally {
    client.close();
  }
}

/// The headers a socket to [uri] carries.
Map<String, String> headersForSocket(Uri uri) =>
    LocalOwnerSecret.headersFor(_asARequest(uri));

Uri _asARequest(Uri uri) =>
    uri.replace(scheme: uri.scheme == 'wss' ? 'https' : 'http');
