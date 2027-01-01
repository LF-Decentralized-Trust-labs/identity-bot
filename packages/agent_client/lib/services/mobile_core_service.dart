import 'package:flutter/services.dart';
import 'backend_process_service.dart';
import 'core_service.dart';
import 'key_math.dart';
import '../config/agent_config.dart';
import 'the_core_in_this_app.dart';
import 'the_owner_at_this_computer.dart';
import 'the_core_renews_its_attestation_on_resume.dart';

class MobileCoreService {
  static const _channel = MethodChannel('com.identityagent/mobilecore');
  static const int defaultPort = 8642;

  /// One keymath operation through the core linked into this app
  /// (`mobilecore.KeyMath`): [request] is the operation's JSON, and the answer
  /// is the JSON the core returned, unchanged.
  ///
  /// The app's native side answers the channel method `keyMath` with
  /// `{op, request}`, off the main thread, logging neither, and fails it with
  /// code `keymath_refused` and the core's reason as the message when the core
  /// refuses: that is a [KeyMathRefused], carrying the message alone. Anything
  /// else (no handler, another failure, no answer) is a [KeyMathUnavailable],
  /// never mistaken for a verdict on the request.
  ///
  /// [invoke] stands in for the channel in a test.
  static Future<String> keyMath(String op, String request,
      {Future<String?> Function(String method, Object? arguments)?
          invoke}) async {
    final String? answer;
    try {
      answer = await (invoke ?? _channel.invokeMethod<String>)(
          'keyMath', {'op': op, 'request': request});
    } on PlatformException catch (e) {
      if (e.code == 'keymath_refused') {
        throw KeyMathRefused(op, e.message ?? 'refused');
      }
      throw KeyMathUnavailable(op, 'the app\'s bridge failed (${e.code})');
    } on MissingPluginException {
      throw KeyMathUnavailable(op, 'this app has no keyMath bridge to its core');
    }
    if (answer == null) {
      throw KeyMathUnavailable(op, 'this app\'s core answered nothing');
    }
    return answer;
  }

  int _port = defaultPort;
  bool _started = false;
  CoreService? _coreClient;

  int get port => _port;
  bool get isStarted => _started;

  String get baseUrl => 'http://127.0.0.1:$_port';

  CoreService get coreClient {
    _coreClient ??= CoreService(baseUrl: baseUrl);
    return _coreClient!;
  }

  /// What the app's native side is given to start the core. The relays come
  /// from the same [BackendProcessService.environmentDefaults] a desktop app
  /// sets, so an app names its relays once for every platform; the native side
  /// passes them to `mobilecore.DeclareRelays` before `StartServer`.
  ///
  /// [localOwnerSecret] is what makes this app, and no other app on the phone,
  /// the owner of the core it starts (`mobilecore.DeclareLocalOwnerSecret`).
  static Map<String, Object> startArguments(
      {String? dataDir, int? port, String? localOwnerSecret}) {
    final defaults = BackendProcessService.environmentDefaults;
    final privateRelay = defaults['RELAY_BASE_URL'] ?? '';
    final publicRelay = defaults['PUBLIC_RELAY_BASE_URL'] ?? '';
    return {
      if (dataDir != null) 'dataDir': dataDir,
      'port': port ?? defaultPort,
      if (privateRelay.isNotEmpty) 'privateRelay': privateRelay,
      if (publicRelay.isNotEmpty) 'publicRelay': publicRelay,
      if (localOwnerSecret != null && localOwnerSecret.isNotEmpty)
        'localOwnerSecret': localOwnerSecret,
    };
  }

  Future<void> startCore({String? dataDir, int? port}) async {
    if (_started) return;

    try {
      final secret = LocalOwnerSecret.mint();
      final result = await _channel.invokeMethod('startServer',
          startArguments(dataDir: dataDir, port: port, localOwnerSecret: secret));
      LocalOwnerSecret.use(secret);

      if (result is Map) {
        _port = result['port'] ?? defaultPort;
      }
      TheCoreInThisApp.isStartingAt(baseUrl);
      // The port the core actually bound, which is not always the one asked
      // for: every request to this computer's core goes there.
      AgentConfig.mobilePort = _port;
      _started = true;
      // Nothing carries the secret until the core on that port proves it holds
      // it. A program holding the port in its place gets nothing.
      if (!await waitForReady()) {
        await forceStopped();
        throw Exception('The Identity Agent on port $_port did not prove it is '
            'the one this app started.');
      }
      _coreClient = CoreService(baseUrl: baseUrl);
      TheCoreRenewsItsAttestationOnResume.install();
    } on PlatformException catch (e) {
      throw Exception('Failed to start Go Core: ${e.message}');
    }
  }

  /// Stops the core, whether or not this object started it: the system can end
  /// a front end's screens and keep its process, and the core in it, for the
  /// next time it is opened. Stopping one that does not run does nothing.
  Future<void> stopCore() async {
    LocalOwnerSecret.askTheCoreAgain();
    try {
      await _channel.invokeMethod('stopServer');
      _started = false;
      _coreClient?.dispose();
      _coreClient = null;
    } on PlatformException catch (e) {
      throw Exception('Failed to stop Go Core: ${e.message}');
    }
  }

  Future<bool> isRunning() async {
    try {
      final result = await _channel.invokeMethod('isRunning');
      return result == true;
    } catch (_) {
      return false;
    }
  }

  /// Whether the core is ACTUALLY answering on its port right now.
  ///
  /// It is asked to prove itself, not only whether something answers.
  ///
  /// Checked over HTTP rather than [isRunning], because the signal that matters
  /// after a long iOS suspension is the socket, not the native pointer: the OS
  /// tears down the listener while the Go side keeps a non-nil server, so
  /// [isRunning] reports true while every request is refused.
  Future<bool> isHealthy() async {
    // Two attempts, because the first request after a cold thaw can miss the
    // window while the just-unfrozen process finishes its first scheduling —
    // declaring the core dead on that single slow response would stop and
    // restart a core that was about to answer. A busy core still answers this
    // lightweight route well within the timeout, so this does not mask a
    // genuinely dead one for longer than two of them.
    for (var attempt = 0; attempt < 2; attempt++) {
      if (await LocalOwnerSecret.proveTheCoreAt(baseUrl)) return true;
      if (attempt == 0) {
        await Future<void>.delayed(const Duration(milliseconds: 300));
      }
    }
    return false;
  }

  /// Returns to a state where [startCore] will actually start the core again,
  /// even when the native stop fails because the listener is already gone.
  ///
  /// [stopCore] leaves [_started] true on a failed stop, and [startCore]
  /// short-circuits on [_started]; after a long suspension the listener is dead
  /// while the flag says started, so a plain restart would be a silent no-op.
  /// This drops the native server pointer (best effort) and clears the local
  /// state unconditionally, so the next [startCore] binds a fresh listener.
  Future<void> forceStopped() async {
    LocalOwnerSecret.askTheCoreAgain();
    try {
      await _channel.invokeMethod('stopServer');
    } catch (_) {
      // The listener may already be gone; the point is only to get the native
      // side to drop its server so a fresh start can bind the port.
    }
    _started = false;
    _coreClient?.dispose();
    _coreClient = null;
  }

  Future<String?> getHealth() async {
    try {
      final result = await _channel.invokeMethod('getHealth');
      return result as String?;
    } on PlatformException catch (e) {
      throw Exception('Health check failed: ${e.message}');
    }
  }

  Future<int> getPort() async {
    try {
      final result = await _channel.invokeMethod('getPort');
      return result as int? ?? 0;
    } catch (_) {
      return 0;
    }
  }

  Future<String> getDataDir() async {
    try {
      final result = await _channel.invokeMethod('getDataDir');
      return result as String? ?? '';
    } catch (_) {
      return '';
    }
  }

  /// Waits until the core answers and has proved that it is the one this app
  /// started, and returns whether it did in time.
  Future<bool> waitForReady(
      {Duration timeout = const Duration(seconds: 10)}) async {
    final deadline = DateTime.now().add(timeout);
    while (DateTime.now().isBefore(deadline)) {
      if (await LocalOwnerSecret.proveTheCoreAt(baseUrl)) return true;
      await Future.delayed(const Duration(milliseconds: 200));
    }
    return false;
  }

  void dispose() {
    _coreClient?.dispose();
    _coreClient = null;
  }
}
