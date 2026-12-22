import 'dart:io';

import 'package:agent_client/config/agent_config.dart';
import 'package:agent_client/services/core_service.dart';
import 'package:agent_client/services/identity_profiles.dart';
import 'package:agent_client/services/mobile_core_service.dart';
import 'package:agent_client/services/point_this_app_at_its_agent.dart';
import 'package:agent_client/services/profile_scope.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:test/test.dart';

/// An app that checks the recorded Identity Agent before pointing at it sets
/// that check once, and every start of a profile's core goes through it: the
/// first start, a switch to another profile, and a profile just begun. A switch
/// that went straight to the unchecked pointing would make the app the front
/// end for whatever the newly opened profile records.
void main() {
  // Read before any test sets it: what an app that sets nothing gets.
  final asShipped = IdentityProfiles.pointThisAppAtTheOpenProfilesAgent;
  late Directory root;
  late List<String> started;
  late List<String> checkedFor;

  setUp(() async {
    HttpOverrides.global = _NoNetwork();
    SharedPreferences.setMockInitialValues({});
    ProfileScope.resetCacheForTest();
    root = Directory.systemTemp.createTempSync('a_profile_switch_test');
    IdentityProfiles.rootOverride = root.path;
    IdentityProfiles.onDesktopForTest = false;
    started = [];
    checkedFor = [];
    IdentityProfiles.mobileCore = _FakeCore(started);
    IdentityProfiles.coreStopper = () async {};
    IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {
      checkedFor.add(await ProfileScope.activeId());
    };
  });

  tearDown(() {
    IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = pointThisAppAtItsAgent;
    IdentityProfiles.onDesktopForTest = null;
    IdentityProfiles.mobileCore = null;
    IdentityProfiles.coreStopper = null;
    IdentityProfiles.rootOverride = null;
    stopPointingThisProcessAnywhere();
    HttpOverrides.global = null;
    root.deleteSync(recursive: true);
  });

  test('without an app of its own, the pointing is the plain one', () {
    expect(asShipped, same(pointThisAppAtItsAgent));
  });

  test('the first start, a switch and a new profile all go through the check',
      () async {
    final first = await ProfileScope.activeId();
    await IdentityProfiles.startTheActiveOne();
    expect(checkedFor, [first]);

    final second = await IdentityProfiles.beginANewOne();
    expect(checkedFor, [first, second]);

    await IdentityProfiles.switchTo(first);
    expect(checkedFor, [first, second, first],
        reason: 'switching back must be checked again: the answer belongs to '
            'the open profile, not to the installation');
    expect(started, hasLength(3));
  });

  test('the check runs after the core answers, never before', () async {
    final order = <String>[];
    IdentityProfiles.mobileCore = _FakeCore(started, order: order);
    IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {
      order.add('checked');
    };
    await IdentityProfiles.startTheActiveOne();
    expect(order, ['started', 'ready', 'checked']);
  });

  group('after a switch that is refused, the previous Identity Agent is let go',
      () {
    setUp(() async {
      await IdentityProfiles.startTheActiveOne();
      AgentConfig.agentOrigin = 'https://previous.example';
      AgentConfig.agentAid = 'Eprevious';
    });

    void expectNobodyElsesAgent() {
      expect(AgentConfig.agentOrigin, isEmpty);
      expect(AgentConfig.agentAid, isEmpty);
    }

    test('when the check throws', () async {
      IdentityProfiles.pointThisAppAtTheOpenProfilesAgent =
          () async => throw StateError('refused');
      await expectLater(IdentityProfiles.beginANewOne(), throwsStateError);
      expectNobodyElsesAgent();
    });

    test('when the check only returns', () async {
      IdentityProfiles.pointThisAppAtTheOpenProfilesAgent = () async {};
      await IdentityProfiles.beginANewOne();
      expectNobodyElsesAgent();
    });

    test('when the new core does not become ready', () async {
      IdentityProfiles.mobileCore = _FakeCore(started, ready: false);
      await expectLater(IdentityProfiles.beginANewOne(), throwsStateError);
      expectNobodyElsesAgent();
    });
  });
}

class _FakeCore implements MobileCoreService {
  _FakeCore(this.started, {this.order, this.ready = true});
  final bool ready;
  final List<String> started;
  final List<String>? order;

  @override
  Future<void> startCore({String? dataDir, int? port}) async {
    started.add(dataDir ?? '');
    order?.add('started');
  }

  @override
  Future<bool> waitForReady({Duration timeout = const Duration(seconds: 10)}) async {
    order?.add('ready');
    return ready;
  }

  @override
  CoreService get coreClient => CoreService(baseUrl: 'http://127.0.0.1:1');

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

/// Every connection fails at once, so nothing in a test reaches a network.
class _NoNetwork extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) =>
      super.createHttpClient(context)
        ..connectionFactory = (uri, proxyHost, proxyPort) =>
            Future.error(const SocketException('no network in this test'));
}
