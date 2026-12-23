import 'dart:async';

/// Whether this app has finished starting, or switching to, the core beside it.
///
/// A front end signs every request through its own core, and until that core is
/// up on its real port, and the app has been told which agent it fronts for,
/// there is nothing correct to sign: a request made in between is signed by
/// whatever holds the default port, or for the previous profile's agent, or not
/// at all. So an app closes this around starting a core or switching profile,
/// and [ControllerSigningClient] holds every request to the agent until it
/// opens again. On a phone, where the core runs inside the app, every request to
/// that core is held too ([TheCoreInThisApp]).
///
/// Open by default. An app that never closes it, and every test that does not,
/// sees no difference.
///
/// Calls nest and overlap safely: it opens when the last one that closed it
/// ends, and it reports a failure if any of them failed.
class TheCoreIsSettled {
  const TheCoreIsSettled._();

  static int _open = 0;
  static Completer<void> _settled = Completer<void>()..complete();
  static bool _worked = true;

  /// Whether anything in what is running now has failed.
  static bool _failed = false;

  /// Runs [startingOrSwitching] with the gate closed, and opens it afterwards
  /// whether or not it worked — a failed start is a refusal with a reason, not
  /// a request waiting for ever.
  static Future<T> during<T>(Future<T> Function() startingOrSwitching) async {
    _begin();
    final piece = _Piece(_current);
    var worked = false;
    try {
      final result =
          await runZoned(startingOrSwitching, zoneValues: {_piece: piece});
      worked = true;
      return result;
    } finally {
      piece.ended = true;
      _end(worked: worked);
    }
  }

  /// The key the work under [during] is known by.
  static final Object _piece = Object();
  static _Piece? get _current => Zone.current[_piece] as _Piece?;

  /// Whether the code asking is itself part of a start or switch that has not
  /// ended. Such code must not wait for the gate: it would wait for itself.
  /// Something it leaves running afterwards is no longer part of it.
  static bool get isRunningThis {
    for (var p = _current; p != null; p = p.within) {
      if (!p.ended) return true;
    }
    return false;
  }

  static void _begin() {
    if (_open == 0) {
      _settled = Completer<void>();
      _failed = false;
    }
    _open++;
  }

  static void _end({required bool worked}) {
    if (!worked) _failed = true;
    if (--_open > 0) return;
    _worked = !_failed;
    _settled.complete();
  }

  /// Whether nothing is starting or switching now.
  static bool get isSettled => _open == 0;

  /// Completes when nothing is starting or switching.
  ///
  /// A loop and not one wait: the waiters resume a microtask after the last
  /// [during] ends, and a new one can begin in that gap. Resuming on the old,
  /// completed signal would let a request out in the middle of that switch, so
  /// the gate is looked at again after every wake.
  static Future<void> untilSettled() async {
    while (_open > 0) {
      await _settled.future;
    }
  }

  /// False when the start or switch that just finished did not work, in which
  /// case requests to the agent are refused rather than sent. While one is
  /// running it still says how the one before went.
  static bool get worked => _worked;

  /// For tests: back to open and working.
  static void reset() {
    _open = 0;
    _failed = false;
    _worked = true;
    if (!_settled.isCompleted) _settled.complete();
    _settled = Completer<void>()..complete();
  }
}

/// One call of [TheCoreIsSettled.during], and the one it was made within.
class _Piece {
  _Piece(this.within);
  final _Piece? within;
  bool ended = false;
}
