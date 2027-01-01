import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart' show kIsWeb, visibleForTesting;
import 'package:http/http.dart' as http;

import 'a_refused_connection.dart';
import '../config/agent_config.dart';
import 'the_core_in_this_app.dart';
import 'the_core_is_settled.dart';

/// The secret that makes this app the owner of the core on this computer.
///
/// Being on the same computer is not enough: every program on a desktop, and
/// every app on a phone, can reach 127.0.0.1. So the app that starts the core
/// chooses a secret, hands it to the core as it starts (the environment on a
/// desktop, the start call on a phone), and sends it with every request to
/// that core. A core this app did not start wrote its secret into its data
/// directory, and this app reads it from there
/// (BackendProcessService.adoptRunningCoresSecret).
///
/// SENT ONLY TO A CORE THAT HAS PROVED ITSELF. Another program can be
/// listening where the app expects its core (on a phone, any app may take the
/// port first), and a secret sent there is given away. So before the secret
/// goes anywhere, the core is asked to prove it holds it ([proveTheCoreAt]): a
/// MAC, keyed by the secret, of a fresh nonce and the port it listens on.
/// Binding the port means a program on the expected port cannot pass the
/// question through to the real core elsewhere and hand back its answer.
///
/// THE PROOF LASTS ONLY AS LONG AS THE CORE IS SURE TO BE STILL THERE. After
/// anything that can have ended it, such as the app being away, a refused
/// connection or a stop, the core is asked again before it is sent anything
/// that carries the secret ([askTheCoreAgain]).
///
/// A browser has none: a page is never the owner of the core it was served
/// from, and proves itself with a session instead.
class LocalOwnerSecret {
  const LocalOwnerSecret._();

  /// The header a request to the core on this computer carries it in.
  static const header = 'X-Local-Owner-Secret';

  /// The environment variable a desktop core is started with.
  static const environmentVariable = 'IDENTITY_AGENT_LOCAL_OWNER_SECRET';

  /// The file in the core's data directory that holds it.
  static const fileName = 'local-owner-secret';

  static String? _current;
  static Uri? _proven;

  /// How often something has happened that can have ended the core, and how
  /// often it had when the core at [_proven] was asked. A proof counts while
  /// the two are the same, so one asked for before such a moment and answered
  /// after it does not count.
  static int _happened = 0;
  static int _provenAsOf = 0;

  /// The secret of the core this app talks to on this computer, once known.
  static String? get current => _current;

  /// A fresh secret for a core about to be started.
  static String mint() {
    final r = Random.secure();
    return base64Url
        .encode(List<int>.generate(32, (_) => r.nextInt(256)))
        .replaceAll('=', '');
  }

  /// Records [secret] as the one the core on this computer was started with.
  /// Nothing is sent with it until a core proves it holds it.
  static void use(String secret) {
    _current = secret.trim();
    _proven = null;
  }

  /// The core may no longer be what listens where it proved itself: it proves
  /// itself again before anything carries the secret there.
  static void askTheCoreAgain() => _happened++;

  /// Whether what listens at [url] has proved itself and nothing has happened
  /// since, asking it if need be, and in any case when [now]. False also when
  /// this app holds no secret to ask about.
  static Future<bool> provesItselfAt(Uri url, {bool now = false}) async {
    // Again when something happened while it was being asked.
    for (var i = 0; i < 3; i++) {
      if (isTheProvenCore(url) && !(now && i == 0)) return true;
      if (!await proveTheCoreAt(url.origin)) return false;
    }
    return isTheProvenCore(url);
  }

  /// The proof a core holding [secret], listening on [port], gives for
  /// [nonce]. The same computation as the core's (server.LocalOwnerProof).
  static String proof(String secret, String nonce, int port) {
    final mac = Hmac(sha256, utf8.encode(secret))
        .convert(utf8.encode('identity-agent local owner proof\n$port\n$nonce'));
    return base64Url.encode(mac.bytes).replaceAll('=', '');
  }

  /// Asks the core at [origin] to prove it holds the secret, and from then on
  /// sends the secret there and nowhere else. Returns whether it did.
  static Future<bool> proveTheCoreAt(String origin,
      {http.Client? using}) async {
    final secret = _current;
    final asOf = _happened;
    if (secret == null || !await isHeldAt(origin, secret, using: using)) {
      return false;
    }
    // Another core was started while this one was being asked.
    if (secret != _current) return false;
    // Never in the place of a later answer.
    final at = Uri.parse(origin);
    if (!isTheProvenCore(at)) {
      _proven = at;
      _provenAsOf = asOf;
    }
    return true;
  }

  /// Whether what answers at [origin] proves that it holds [secret]. It changes
  /// nothing about which core this front end sends its own secret to. Where no
  /// answer comes in time the answer is [whenLate].
  static Future<bool> isHeldAt(String origin, String secret,
      {http.Client? using, bool whenLate = false}) async {
    final at = Uri.tryParse(origin);
    if (kIsWeb || secret.isEmpty || at == null) return false;
    // An IP literal, never a name. "localhost" may resolve to ::1 as well as
    // 127.0.0.1, and the core listens on one of them only: a program on the
    // other, on the same port, could pass the question through and be taken
    // for the core.
    if (!isOnThisComputer(at)) return false;
    final r = Random.secure();
    final nonce = base64Url
        .encode(List<int>.generate(24, (_) => r.nextInt(256)))
        .replaceAll('=', '');
    // Never the transport: until this answers, nothing may carry the secret.
    final client = using ?? http.Client();
    try {
      final question = http.Request(
          'GET',
          at.replace(
              path: '/api/local-owner/proof', queryParameters: {'nonce': nonce}))
        // What listens there answers itself, or not at all.
        ..followRedirects = false;
      final resp = await client
          .send(question)
          .then(http.Response.fromStream)
          .timeout(const Duration(seconds: 3));
      if (resp.statusCode != 200) return false;
      final got = (jsonDecode(resp.body) as Map)['proof']?.toString() ?? '';
      return got == proof(secret, nonce, at.port);
    } on TimeoutException {
      return whenLate;
    } catch (_) {
      return false;
    } finally {
      if (using == null) client.close();
    }
  }

  static const _loopbackLiterals = {'127.0.0.1', '::1'};

  /// Whether [url] is an address a core on this computer can prove itself at.
  static bool isOnThisComputer(Uri url) =>
      _loopbackLiterals.contains(url.host);

  /// Whether a request to [url] goes to the core that proved itself, with
  /// nothing since that can have ended it: the same address, exactly as
  /// proven, and the same port. 127.0.0.1 and ::1 are different listeners, and
  /// so is a name that resolves to either.
  static bool isTheProvenCore(Uri url) =>
      _provenAsOf == _happened && isWhereItProvedItself(url);

  /// Whether [url] is where the core last proved itself, though it may have to
  /// again.
  static bool isWhereItProvedItself(Uri url) {
    final p = _proven;
    if (p == null) return false;
    return url.host == p.host && url.port == p.port && url.scheme == p.scheme;
  }

  /// Whether [url] is the core this front end uses, proven or not.
  static bool isTheCore(Uri url) =>
      TheCoreInThisApp.isAt(url) ||
      isWhereItProvedItself(url) ||
      (isOnThisComputer(url) &&
          url.port == Uri.tryParse(AgentConfig.coreBaseUrl)?.port);

  /// The header to send to [url]: the secret if [url] is the proven core.
  static Map<String, String> headersFor(Uri url) {
    final s = _current;
    if (kIsWeb || s == null || s.isEmpty || !isTheProvenCore(url)) return const {};
    return {header: s};
  }

  @visibleForTesting
  static void forget() {
    _current = null;
    _proven = null;
  }
}

/// The transport every request from this app goes through.
///
/// It adds the [LocalOwnerSecret] to a request for the core that proved it
/// holds it, and to nothing else, so the secret never reaches a relay, a
/// witness, another person's agent or a program impersonating the core. Every
/// client in this package is built on it, which is what makes "a request to
/// the local core carries the secret" true of a request somebody adds
/// tomorrow. For the same reason it is where a request to a core that runs
/// inside this front end waits for it, and brings it back ([TheCoreInThisApp]), and
/// where a request to any core is refused once the identity it was made for is
/// no longer the open one ([TheCoreIsSettled.whose]).
class ProvingThisComputer extends http.BaseClient {
  ProvingThisComputer([http.Client? inner]) : _inner = inner ?? http.Client();

  /// One transport for code that sends a request without building a client
  /// of its own. Kept open for the life of the app, like the client a bare
  /// `http.get` would have made each time.
  static final http.Client shared = ProvingThisComputer();

  /// The transport for a client: [inner] with the secret added, or [inner]
  /// itself when it already is one.
  static http.Client over([http.Client? inner]) =>
      inner is ProvingThisComputer ? inner : ProvingThisComputer(inner);

  final http.Client _inner;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (!LocalOwnerSecret.isTheCore(request.url)) {
      return _sendNow(request, () {});
    }
    final whose = TheCoreIsSettled.whose;
    Future<http.StreamedResponse> sendIt(http.BaseRequest r) => _sendNow(
        r, () => TheCoreInThisApp.refuseUnlessStillOpen(whose, r.url));
    return TheCoreInThisApp.isAt(request.url)
        ? TheCoreInThisApp.reach(request, whose, sendIt)
        : sendIt(request);
  }

  /// [check] throws when the request may not be sent. It is asked last, with
  /// nothing to wait for between it and the sending.
  Future<http.StreamedResponse> _sendNow(
      http.BaseRequest request, void Function() check) async {
    // Never one from before the core was started again.
    request.headers.remove(LocalOwnerSecret.header);
    if (LocalOwnerSecret.isWhereItProvedItself(request.url) &&
        !await LocalOwnerSecret.provesItselfAt(request.url) &&
        TheCoreInThisApp.isAt(request.url)) {
      throw TheCoreInThisAppDidNotAnswer(request.url);
    }
    check();
    final owner = LocalOwnerSecret.headersFor(request.url);
    request.headers.addAll(owner);
    // A connection to what has not proved itself is not kept: a later request,
    // sent once the core has, would go out on it.
    if (owner.isEmpty && LocalOwnerSecret.isOnThisComputer(request.url)) {
      request.persistentConnection = false;
    }
    try {
      return await _inner.send(request);
    } catch (e) {
      // Nothing listens there now, so whatever does next is asked first.
      if (nobodyWasListening(e) &&
          LocalOwnerSecret.isWhereItProvedItself(request.url)) {
        LocalOwnerSecret.askTheCoreAgain();
      }
      rethrow;
    }
  }

  @override
  void close() => _inner.close();
}
