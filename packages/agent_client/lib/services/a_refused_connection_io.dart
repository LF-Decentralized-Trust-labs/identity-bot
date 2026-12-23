import 'dart:io' show SocketException;

/// "Connection refused", as each system numbers it: iOS and macOS, Android and
/// Linux, Windows (two).
const _refused = {61, 111, 10061, 1225};

/// Whether [error] says that nothing was listening at the address, so that no
/// part of the request was sent. True of no other failure: one that came after
/// the connection was made leaves it unknown what the other side did.
///
/// `package:http` throws a ClientException that is also the SocketException.
bool nobodyWasListening(Object error) =>
    error is SocketException && _refused.contains(error.osError?.errorCode);
