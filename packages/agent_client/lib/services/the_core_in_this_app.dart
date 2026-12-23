import 'dart:async';

import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:flutter/widgets.dart'
    show AppLifecycleListener, AppLifecycleState, WidgetsBinding;
import 'package:http/http.dart' as http;

import '../config/agent_config.dart';
import 'a_refused_connection.dart';
import 'a_whole_request.dart';
import 'the_core_is_settled.dart';
import 'the_owner_at_this_computer.dart';

/// The core that runs inside this app, on a phone or tablet, and what every
/// request to it does while it is away.
///
/// The system can suspend the app and take the core's listening socket with
/// it. The app then comes back with a core nobody can reach, and a screen that
/// asks before it has been brought back is told "connection refused". So a
/// request to this core:
///
///  1. waits while the core is starting or being switched
///     ([TheCoreIsSettled]);
///  2. is sent, once the core has proved that it is the one this app started
///     ([LocalOwnerSecret]);
///  3. if it did not, or nothing was listening, brings the core back and is
///     sent once more, on the same condition.
///
/// The proof holds while the app is in front, where the system leaves the
/// socket alone. Each time the app leaves or comes back the core is asked
/// again, and while the app is away it is asked before every request, since
/// the app can be suspended at any moment then. What cannot prove itself is
/// sent nothing but the question.
///
/// Sending again is safe because a refused connection carried nothing: the
/// core never saw the first one. After any other failure the request is not
/// repeated, since the core may already have acted on it.
///
/// [ProvingThisComputer], the one transport under every client in this
/// package, asks this for every request, so no screen or service has to know.
/// A desktop's core is a process of its own that is not suspended with the
/// app, so there nothing is registered here and requests go straight out.
class TheCoreInThisApp {
  const TheCoreInThisApp._();

  /// How long a request waits for the core to settle before it is refused.
  static const waitAtMost = Duration(seconds: 90);

  static Future<void> Function()? _bringBack;
  static String? _holding;
  static final Set<String> _addresses = {};
  static AppLifecycleListener? _hook;

  /// Whether the app is out of sight, where the system may suspend it, or
  /// cannot tell.
  static bool _away = true;

  /// Records that the core in this app is being started at [origin]. From here
  /// on nothing is sent there before the core has proved itself, whether or not
  /// the start is ever finished.
  static void isStartingAt(String origin) =>
      _addresses.add(_originOf(Uri.parse(origin)));

  /// Records that the core in this app was started on [dataDirectory] and is
  /// at [AgentConfig.coreBaseUrl]. [bringBack] starts it again if it has
  /// stopped answering, holding [TheCoreIsSettled] while it does, and does
  /// nothing if it answers.
  static void startedOn(String dataDirectory,
      {required Future<void> Function() bringBack}) {
    _holding = dataDirectory;
    _bringBack = bringBack;
    _addresses.add(_originOf(Uri.parse(AgentConfig.coreBaseUrl)));
    _followTheApp();
  }

  /// Follows the app leaving and coming back. Before the Flutter binding
  /// exists there is nothing to follow, and the app counts as away.
  static void _followTheApp() {
    if (_hook != null) return;
    final WidgetsBinding binding;
    try {
      binding = WidgetsBinding.instance;
    } catch (_) {
      return;
    }
    _away = !_isInFront(binding.lifecycleState);
    _hook = AppLifecycleListener(onStateChange: (state) {
      _away = !_isInFront(state);
      LocalOwnerSecret.askTheCoreAgain();
    });
  }

  /// Inactive is still in front: behind a system dialog, say.
  static bool _isInFront(AppLifecycleState? state) =>
      state == AppLifecycleState.resumed || state == AppLifecycleState.inactive;

  @visibleForTesting
  static void forget() {
    _bringBack = null;
    _holding = null;
    _addresses.clear();
    _hook?.dispose();
    _hook = null;
    _away = true;
  }

  static String _originOf(Uri url) => '${url.scheme}://${url.host}:${url.port}';

  /// Whether [url] is the core in this app, at any address it has had: it
  /// takes another port when its own is held, and a service made earlier still
  /// has the old one.
  static bool isAt(Uri url) => _addresses.contains(_originOf(url));

  /// Sends [request], which [isAt] this core, through [send].
  static Future<http.StreamedResponse> reach(http.BaseRequest request,
      Future<http.StreamedResponse> Function(http.BaseRequest) send) async {
    // Part of the start or switch itself, which would wait for ever for its
    // own end.
    if (TheCoreIsSettled.isRunningThis) {
      if (await provesItself(request.url)) return send(request);
      throw TheCoreInThisAppDidNotAnswer(request.url);
    }

    // The identity this was asked of: the last one whose core was started,
    // also while that core is being brought back or another is being opened.
    final askedOf = _holding;

    final whole = await theWholeOf(request);
    final now = await _whereItProvesItself(askedOf, request.url);
    if (now != null) {
      try {
        return await send(now == whole.url ? whole : aCopyOf(whole, url: now));
      } catch (e) {
        if (!nobodyWasListening(e)) rethrow;
      }
    }

    // Somebody else may be bringing it back already, or switching.
    await _untilSettled(request.url);
    _refuseIfMoved(askedOf, request.url);
    await bringItBackIfAway();
    final back = await _whereItProvesItself(askedOf, request.url);
    if (back == null) throw TheCoreInThisAppDidNotAnswer(request.url);
    try {
      return await send(aCopyOf(whole, url: back));
    } catch (e) {
      if (!nobodyWasListening(e)) rethrow;
      throw TheCoreInThisAppDidNotAnswer(request.url);
    }
  }

  /// Whether what listens at [url], which [isAt] this core, has proved that it
  /// is the core, asking it when the last answer no longer counts.
  static Future<bool> provesItself(Uri url) async {
    // No core was given a secret, so there is nothing to ask it about.
    if (LocalOwnerSecret.current == null) return true;
    return LocalOwnerSecret.provesItselfAt(url, now: _away);
  }

  /// Where [url] is on the core now, once nothing is starting or switching and
  /// the core there has proved itself, or null if it does not.
  static Future<Uri?> _whereItProvesItself(String? askedOf, Uri url) async {
    while (true) {
      await _untilSettled(url);
      _refuseIfMoved(askedOf, url);
      final now = whereItIsNow(url);
      final proved = await provesItself(now);
      // Not while another core was being started as this one was asked.
      if (!TheCoreIsSettled.isSettled || now != whereItIsNow(url)) continue;
      _refuseIfMoved(askedOf, url);
      return proved ? now : null;
    }
  }

  /// Starts the core in this app again if it has stopped answering. Does
  /// nothing where no core runs inside the app, and never throws: a request
  /// that follows finds out for itself.
  static Future<void> bringItBackIfAway() async {
    try {
      await _bringBack?.call().timeout(waitAtMost);
    } catch (e) {
      debugPrint('[core] the core in this app was not brought back: $e');
    }
  }

  static Future<void> _untilSettled(Uri url) async {
    try {
      await TheCoreIsSettled.untilSettled().timeout(waitAtMost);
    } on TimeoutException {
      throw TheCoreInThisAppDidNotAnswer(url);
    }
  }

  /// [url], which [isAt] this core, at the port the core has now.
  static Uri whereItIsNow(Uri url) {
    final core = Uri.parse(AgentConfig.coreBaseUrl);
    return url.replace(scheme: core.scheme, host: core.host, port: core.port);
  }

  /// A request made of one identity is never delivered to another that was
  /// opened while it waited.
  static void _refuseIfMoved(String? askedOf, Uri url) {
    if (askedOf != null && askedOf != _holding) {
      throw TheCoreInThisAppDidNotAnswer(url,
          'Another identity was opened on this device before this was done. '
          'Nothing was sent.');
    }
  }
}

/// The core in this app could not be reached, or no longer holds the identity
/// that was asked. The request was not delivered.
///
/// A [http.ClientException], so everything that already treats a failed
/// request as "could not reach it" does so here. It prints as its sentence
/// alone, because screens show a failure by printing it.
class TheCoreInThisAppDidNotAnswer extends http.ClientException {
  TheCoreInThisAppDidNotAnswer(Uri url,
      [String why = 'The Identity Agent on this device is not answering. '
          'Try again in a moment.'])
      : super(why, url);

  @override
  String toString() => message;
}
