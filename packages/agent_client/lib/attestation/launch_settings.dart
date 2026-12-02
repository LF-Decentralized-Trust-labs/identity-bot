import 'dart:typed_data';

/// Which launch settings an owner accepts of a sealed machine.
///
/// The settings (the SEV-SNP guest POLICY) are chosen by whoever launches the
/// machine and are not part of the launch measurement: the same software
/// launched with debugging allowed, or with a migration agent allowed, measures
/// the same. So a report is accepted only at a POLICY on a short list of whole
/// values, never by looking at single bits, and a bit a later firmware defines
/// is refused until a value is added on purpose.
///
/// The core holds the same list (identity-agent-core/secureenclave/
/// launch_settings.go, which says what each field of the values is). Both are
/// tested against identity-agent-core/secureenclave/launch-settings-vectors.json.
class LaunchSettings {
  LaunchSettings._();

  /// A machine launched for production.
  static final BigInt production = BigInt.from(0x30000);

  /// A machine launched for development on real hardware: production's, with
  /// debugging allowed.
  static final BigInt development = BigInt.from(0xb0000);

  /// What a development attestation report carries: the debug bit alone.
  static final BigInt _developmentReport = BigInt.from(0x80000);

  /// Every POLICY value an owner of that realm accepts.
  static List<BigInt> accepted({required bool development}) => development
      ? [LaunchSettings.development, _developmentReport]
      : [production];

  /// Whether an owner of that realm accepts a machine launched with [policy].
  static bool policyAccepted(BigInt policy, {required bool development}) =>
      accepted(development: development).contains(policy);

  /// Whether [reportIdMa], a report's REPORT_ID_MA field, names a migration
  /// agent. A machine with none carries one repeated filler byte: the hardware
  /// writes ones, and a development attestation report leaves zeros. Anything
  /// else is an id.
  static bool namesAMigrationAgent(Uint8List reportIdMa) =>
      !(reportIdMa.every((b) => b == 0x00) ||
          reportIdMa.every((b) => b == 0xFF));
}
