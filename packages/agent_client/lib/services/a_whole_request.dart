import 'package:http/http.dart' as http;

/// [request] with its body in hand, so that it can be signed or sent again.
///
/// A [http.Request] already is one and is returned as it is. A streamed or
/// multipart request is read once, here. The headers are copied AFTER
/// finalize(): a multipart request sets its content-type, boundary included,
/// only when it is finalized, and a copy taken first sends the body without
/// the boundary that delimits it.
Future<http.Request> theWholeOf(http.BaseRequest request) async {
  if (request is http.Request) return request;
  final bytes = await request.finalize().toBytes();
  return _filled(http.Request(request.method, request.url), request, bytes);
}

/// A copy of [request] that has not been sent, for [url] when that is given.
http.Request aCopyOf(http.Request request, {Uri? url}) => _filled(
    http.Request(request.method, url ?? request.url),
    request,
    request.bodyBytes);

http.Request _filled(http.Request to, http.BaseRequest from, List<int> body) =>
    to
      ..headers.addAll(from.headers)
      ..bodyBytes = body
      ..followRedirects = from.followRedirects
      ..maxRedirects = from.maxRedirects
      ..persistentConnection = from.persistentConnection;
