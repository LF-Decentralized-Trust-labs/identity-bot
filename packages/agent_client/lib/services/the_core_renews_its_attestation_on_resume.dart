import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:flutter/widgets.dart' show AppLifecycleListener, WidgetsBinding;

import '../config/agent_config.dart';
import 'core_service.dart';

/// Asks the core on this device to renew its self-attestation whenever the app
/// comes back to the foreground.
///
/// The core attests itself and refuses to approve a sign-in once that
/// attestation is older than its cadence. It checks the age every few minutes
/// by its own timer, but a timer does not run while a phone or tablet sleeps or
/// the app is suspended, so the first sign-in after a long absence could meet
/// a record that went stale while the device was asleep. Asking on resume
/// renews it at once. The core renews only when the record is half a cadence
/// old, so asking when nothing is due costs it a clock read.
///
/// Installed by what every app passes through once its core is answering:
/// [pointThisAppAtItsAgent], which each start, each adoption of a core already
/// running and each switch of profile calls, and also by the two functions
/// that start a core ([MobileCoreService.startCore] on iOS and Android,
/// [BackendProcessService.start] on macOS and Windows) for an app that starts
/// one without that step. Only the first call installs, so every app that
/// runs a core gets it without wiring anything.
class TheCoreRenewsItsAttestationOnResume {
  static AppLifecycleListener? _hook;

  /// What is asked on resume. A seam for tests.
  @visibleForTesting
  static Future<void> Function() ask = _askTheCore;

  static Future<void> _askTheCore() async {
    final core = CoreService(baseUrl: AgentConfig.coreBaseUrl);
    try {
      await core.renewSelfAttestationIfDue();
    } finally {
      core.dispose();
    }
  }

  /// Listens for the app returning to the foreground. Safe to call more than
  /// once; only the first call installs. Does nothing before the Flutter
  /// binding exists (a start from a test or a background isolate), since
  /// there is no app lifecycle to follow there.
  static void install() {
    if (_hook != null) return;
    try {
      WidgetsBinding.instance;
    } catch (_) {
      return;
    }
    _hook = AppLifecycleListener(onResume: () {
      ask().catchError((Object e) {
        // The core reports a failed attestation to its owner itself; this is
        // only the request not getting there (the core still waking up).
        debugPrint('[attestation] could not ask the core to renew on resume: $e');
      });
    });
  }

  @visibleForTesting
  static void uninstallForTest() {
    _hook?.dispose();
    _hook = null;
    ask = _askTheCore;
  }
}
