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
/// ends, and it reports how the last start in it went.
///
/// It also knows WHICH IDENTITY each thing belongs to. Every log-out and every
/// opening makes a new one ([toAnotherIdentity]), and a hold, a start and a
/// request each remember the one they were made for ([whose]). What was made
/// for one that is no longer open is not sent, and says nothing about how the
/// start of the next one went.
class TheCoreIsSettled {
  const TheCoreIsSettled._();

  static int _open = 0;
  static Completer<void> _settled = Completer<void>()..complete();
  static bool _worked = true;

  /// The identity that is open, by nothing but being this object.
  static Object _identity = Object();

  /// How many log-outs and openings are under way.
  static int _changing = 0;

  /// What closes a connection that belongs to the open identity.
  static final Set<void Function()> _closes = {};

  /// Runs [startingOrSwitching] with the gate closed, and opens it afterwards
  /// whether or not it worked — a failed start is a refusal with a reason, not
  /// a request waiting for ever.
  static Future<T> during<T>(Future<T> Function() startingOrSwitching) async {
    _begin();
    final piece = _Piece(_current, _identity);
    for (var p = piece.within; p != null; p = p.within) {
      p.hadOneWithin = true;
    }
    var worked = false;
    try {
      final result =
          await runZoned(startingOrSwitching, zoneValues: {_piece: piece});
      worked = true;
      return result;
    } finally {
      piece.ended = true;
      _end(piece, worked: worked);
    }
  }

  /// Runs a log-out, or the opening of another identity: [stop] ends the core
  /// that is open, and [start], if given, starts the next one. Requests are held
  /// as in [during]. From the end of [stop] this is about the next identity.
  static Future<void> toAnotherIdentity(Future<void> Function() stop,
          [Future<void> Function()? start]) =>
      during(() async {
        _changing++;
        try {
          try {
            await stop();
          } finally {
            _identity = Object();
            for (var p = _current; p != null; p = p.within) {
              if (!p.onlyAsks) p.whose = _identity;
            }
            final closes = {..._closes};
            _closes.clear();
            for (final close in closes) {
              close();
            }
          }
          await start?.call();
        } finally {
          _changing--;
        }
      });

  /// Which identity a request made now is for: that of the start or switch it
  /// is part of, or else the open one. Null while another one is being opened
  /// or this one logs out, when it is for neither.
  static Object? get whose {
    for (var p = _current; p != null; p = p.within) {
      if (!p.ended) return p.whose;
    }
    return _changing > 0 ? null : _identity;
  }

  /// Whether the identity [whose] named is still the open one. Asked right
  /// before anything made for it is sent. Once it logs out, only what its own
  /// start asks still goes out.
  static bool isStillOpen(Object? whose) =>
      identical(whose, _identity) && (_changing == 0 || isRunningThis);

  /// Has [close] called once, when the open identity logs out or another is
  /// opened. The answer takes that back.
  static void Function() whenItChanges(void Function() close) {
    _closes.add(close);
    return () => _closes.remove(close);
  }

  /// Runs [asking] so that every request it makes is for [whose]. What it leaves
  /// running once it has completed asks for itself again.
  static Future<T> askingFor<T>(
      Object? whose, Future<T> Function() asking) async {
    final piece = _Piece(_current, whose, onlyAsks: true);
    try {
      return await runZoned(asking, zoneValues: {_piece: piece});
    } finally {
      piece.ended = true;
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
      if (!p.ended && !p.onlyAsks) return true;
    }
    return false;
  }

  static void _begin() {
    if (_open == 0) _settled = Completer<void>();
    _open++;
  }

  /// The last start to end says how it went, so a second try counts. One that
  /// works around others adds nothing to what they said, and one for an identity
  /// that is no longer open is not asked.
  static void _end(_Piece piece, {required bool worked}) {
    if (identical(piece.whose, _identity) && !(worked && piece.hadOneWithin)) {
      _worked = worked;
    }
    if (--_open == 0) _settled.complete();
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

  /// False when the last start or switch to finish did not work, in which case
  /// requests to the Identity Agent are refused rather than sent.
  static bool get worked => _worked;

  /// For tests: back to open and working.
  static void reset() {
    _open = 0;
    _changing = 0;
    _identity = Object();
    _closes.clear();
    _worked = true;
    if (!_settled.isCompleted) _settled.complete();
    _settled = Completer<void>()..complete();
  }
}

/// One call of [TheCoreIsSettled.during], or with [onlyAsks] one of
/// [TheCoreIsSettled.askingFor], the one it was made within, and the identity it
/// is for.
class _Piece {
  _Piece(this.within, this.whose, {this.onlyAsks = false});
  final _Piece? within;
  Object? whose;
  final bool onlyAsks;
  bool hadOneWithin = false;
  bool ended = false;
}
