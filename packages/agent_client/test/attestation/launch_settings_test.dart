import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:agent_client/attestation/attestation_verifier.dart';
import 'package:agent_client/attestation/launch_settings.dart';
import 'package:agent_client/attestation/snp_report.dart';
import 'package:test/test.dart';

/// The vectors are the core's file, read in place: the core's check and this
/// package's are tested against the same cases, so the two cannot differ.
void main() {
  final vectors = jsonDecode(File(
          '../../identity-agent-core/secureenclave/launch-settings-vectors.json')
      .readAsStringSync()) as Map<String, dynamic>;
  BigInt policyOf(String s) => BigInt.parse(s.substring(2), radix: 16);

  Uint8List reportWith({required BigInt policy, Uint8List? reportIdMa}) {
    final r = Uint8List(SnpReport.reportSize);
    final view = ByteData.sublistView(r, 0x08, 0x10);
    view.setUint32(
        0, (policy & BigInt.from(0xFFFFFFFF)).toInt(), Endian.little);
    view.setUint32(4, (policy >> 32).toInt(), Endian.little);
    if (reportIdMa != null) r.setRange(0x160, 0x180, reportIdMa);
    r.setRange(0x50, 0x50 + 64, bindReportData('a-connection'));
    return r;
  }

  test('the accepted values are the ones in the vector file', () {
    final accepted = vectors['accepted'] as Map<String, dynamic>;
    expect(LaunchSettings.accepted(development: false),
        (accepted['production'] as List).map((s) => policyOf(s as String)));
    expect(LaunchSettings.accepted(development: true),
        (accepted['development'] as List).map((s) => policyOf(s as String)));
  });

  test('only a listed launch policy is accepted, read from a report', () {
    final cases = vectors['policies'] as List;
    expect(cases, isNotEmpty);
    for (final c in cases.cast<Map<String, dynamic>>()) {
      final policy = policyOf(c['policy'] as String);
      final read = SnpReport(reportWith(policy: policy)).policy;
      expect(read, policy,
          reason: 'the report reader lost bits of ${c['policy']}');
      expect(LaunchSettings.policyAccepted(read, development: false),
          c['production'],
          reason: 'production, ${c['policy']}: ${c['what']}');
      expect(LaunchSettings.policyAccepted(read, development: true),
          c['development'],
          reason: 'development, ${c['policy']}: ${c['what']}');
    }
  });

  test('one bit from an accepted value is refused', () {
    for (final development in [false, true]) {
      final accepted = LaunchSettings.accepted(development: development);
      for (final value in accepted) {
        for (var bit = 0; bit < 64; bit++) {
          final p = value ^ (BigInt.one << bit);
          if (accepted.contains(p)) continue;
          expect(LaunchSettings.policyAccepted(p, development: development),
              isFalse,
              reason: '0x${p.toRadixString(16)}');
        }
      }
    }
    for (final p in LaunchSettings.accepted(development: false)) {
      expect(LaunchSettings.policyAccepted(p, development: true), isFalse,
          reason: 'no value is accepted by both realms');
    }
  });

  test('a migration agent\'s id is read from its own field', () {
    final cases = vectors['migration_agent_ids'] as List;
    expect(cases, isNotEmpty);
    for (final c in cases.cast<Map<String, dynamic>>()) {
      final hex = c['id'] as String;
      final id = Uint8List.fromList([
        for (var i = 0; i < hex.length; i += 2)
          int.parse(hex.substring(i, i + 2), radix: 16)
      ]);
      final report = SnpReport(
          reportWith(policy: LaunchSettings.production, reportIdMa: id));
      expect(LaunchSettings.namesAMigrationAgent(report.reportIdMa),
          c['names_one'],
          reason: c['what'] as String);
    }
  });

  group('the verifier, at the expected measurement and bound to the connection',
      () {
    AttestationFailure? failureOf(Uint8List report,
        {bool development = false}) {
      final v = AttestationVerifier(
        trustedRootFingerprints: {'00' * 48},
        expectedMeasurements: {'00' * 48},
        allowDebuggableGuest: development,
      );
      try {
        v.verify(reportBytes: report, chain: [], boundTo: 'a-connection');
      } on AttestationException catch (e) {
        return e.failure;
      }
      return null;
    }

    test('refuses every launch policy the vector file refuses', () {
      for (final c
          in (vectors['policies'] as List).cast<Map<String, dynamic>>()) {
        final report = reportWith(policy: policyOf(c['policy'] as String));
        for (final development in [false, true]) {
          final accepted =
              c[development ? 'development' : 'production'] as bool;
          final failure = failureOf(report, development: development);
          // An accepted report goes on to the chain, which is empty here.
          expect(
              failure,
              accepted
                  ? AttestationFailure.chainBroken
                  : anyOf(AttestationFailure.launchSettingsNotAccepted,
                      AttestationFailure.debuggable),
              reason: '${c['policy']} development=$development: ${c['what']}');
        }
      }
    });

    test('refuses a report that names a migration agent', () {
      final id = Uint8List(32)..fillRange(0, 32, 0x5A);
      expect(
          failureOf(
              reportWith(policy: LaunchSettings.production, reportIdMa: id)),
          AttestationFailure.launchSettingsNotAccepted);
      expect(
          failureOf(
              reportWith(policy: LaunchSettings.development, reportIdMa: id),
              development: true),
          AttestationFailure.launchSettingsNotAccepted);
    });
  });
}
