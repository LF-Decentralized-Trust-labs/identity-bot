import 'dart:convert';
import 'dart:typed_data';
import 'package:http/http.dart' as http;
import 'package:agent_client/services/the_key_is_not_held_by_the_core.dart';

import 'key_math.dart';
import 'owner_signing_client.dart';
import 'signing_a_ceremony_rotation.dart' show DeviceSignature;
import 'the_ceremony_this_device_agreed_to.dart' show CeremonyNotSigned;
import 'signing_an_event.dart';
import 'the_stored_event_this_phrase_would_have_made.dart';
import 'the_witnesses_of_this_devices_events.dart' show WitnessSet;
import 'root_seed_handoff.dart';
import '../crypto/keys.dart';
import '../models/person_not_authenticated.dart';
import '../models/public_name_rule.dart';
import '../models/waiting_requests.dart';
import '../models/what_the_watcher_found.dart';
import 'the_agent_this_app_talks_to.dart';
import '../config/agent_config.dart';
import '../config/accepted_measurements.dart' show MeasurementBundleSource, refreshMeasurementList;
import '../config/the_publishers_list_verdict.dart';

class HealthResponse {
  final String status;
  final String agent;
  final String version;
  final String uptime;
  final String timestamp;
  final String mode;

  HealthResponse({
    required this.status,
    required this.agent,
    required this.version,
    required this.uptime,
    required this.timestamp,
    required this.mode,
  });

  factory HealthResponse.fromJson(Map<String, dynamic> json) {
    return HealthResponse(
      status: json['status'] ?? 'unknown',
      agent: json['agent'] ?? 'unknown',
      version: json['version'] ?? '0.0.0',
      uptime: json['uptime'] ?? '0s',
      timestamp: json['timestamp'] ?? '',
      mode: json['mode'] ?? 'unknown',
    );
  }

  bool get isActive => status == 'active';
}

class CoreInfoResponse {
  final String name;
  final String description;
  final String version;
  final String phase;
  final List<String> capabilities;

  /// The add-ons the agent includes (`add_ons`), such as `ai_agents` and
  /// `sandboxed_apps`. Null when the agent does not say, as a core older than
  /// add-ons does not: there, everything is present.
  final List<String>? addOns;

  CoreInfoResponse({
    required this.name,
    required this.description,
    required this.version,
    required this.phase,
    required this.capabilities,
    this.addOns,
  });

  factory CoreInfoResponse.fromJson(Map<String, dynamic> json) {
    return CoreInfoResponse(
      name: json['name'] ?? '',
      description: json['description'] ?? '',
      version: json['version'] ?? '',
      phase: json['phase'] ?? '',
      capabilities: List<String>.from(json['capabilities'] ?? []),
      addOns: json['add_ons'] is List ? List<String>.from(json['add_ons']) : null,
    );
  }
}

class IdentityResponse {
  final bool initialized;
  final String? aid;
  final String? publicKey;
  final String? nextKeyDigest;
  final String? created;
  final int? eventCount;

  /// Where this Identity Agent is an organisation's machine: the digest of the
  /// witnessed establishment event that lists no key of this machine, because
  /// the organisation's owners named another machine, or none. While set, the
  /// machine signs nothing as the organisation; it is cleared once the owners
  /// list the machine's key again. Null otherwise.
  final String? noLongerListed;

  /// The organisation's owners have named another machine, or none, and this
  /// one no longer signs as the organisation.
  bool get isNoLongerListed => (noLongerListed ?? '').isNotEmpty;

  /// The digest of a rotation of this identity that this device did not make:
  /// somebody else holds its next keys. While set, this device signs nothing
  /// as the identity, also after it has taken that rotation into its own key
  /// history; it is cleared once the identity is recovered on this device.
  /// Null otherwise.
  final String? rotatedElsewhere;

  /// This identity was rotated from somewhere else, and this device signs
  /// nothing as it for now.
  bool get isRotatedElsewhere => (rotatedElsewhere ?? '').isNotEmpty;

  IdentityResponse({
    required this.initialized,
    this.aid,
    this.publicKey,
    this.nextKeyDigest,
    this.created,
    this.eventCount,
    this.noLongerListed,
    this.rotatedElsewhere,
  });

  factory IdentityResponse.fromJson(Map<String, dynamic> json) {
    return IdentityResponse(
      initialized: json['initialized'] ?? false,
      aid: json['aid'],
      publicKey: json['public_key'],
      nextKeyDigest: json['next_key_digest'],
      created: json['created'],
      eventCount: json['event_count'],
      noLongerListed: json['no_longer_listed'] as String?,
      rotatedElsewhere: json['rotated_elsewhere'] as String?,
    );
  }
}

class OobiResponse {
  final String oobiUrl;
  final String aid;
  final String publicKey;
  final String baseUrl;
  final bool tunnelActive;
  final String tunnelProvider;
  final String tunnelError;
  final String endpointUrl;
  final String endpointSource;

  OobiResponse({
    required this.oobiUrl,
    required this.aid,
    required this.publicKey,
    required this.baseUrl,
    this.tunnelActive = false,
    this.tunnelProvider = '',
    this.tunnelError = '',
    this.endpointUrl = '',
    this.endpointSource = '',
  });

  factory OobiResponse.fromJson(Map<String, dynamic> json) {
    return OobiResponse(
      oobiUrl: json['oobi_url'] ?? '',
      aid: json['aid'] ?? '',
      publicKey: json['public_key'] ?? '',
      baseUrl: json['base_url'] ?? '',
      tunnelActive: json['tunnel_active'] == true,
      tunnelProvider: json['tunnel_provider'] ?? '',
      tunnelError: json['tunnel_error'] ?? '',
      endpointUrl: json['endpoint_url'] ?? '',
      endpointSource: json['endpoint_source'] ?? '',
    );
  }
}

class JCardResponse {
  final String fullName;
  final String familyName;
  final String givenName;
  final String org;
  final String title;
  final String email;
  final String tel;
  final String note;
  final String uid;
  final String xKeriAid;
  final String xKeriOobi;
  final String xKeriRole;

  JCardResponse({
    required this.fullName,
    this.familyName = '',
    this.givenName = '',
    this.org = '',
    this.title = '',
    this.email = '',
    this.tel = '',
    this.note = '',
    this.uid = '',
    this.xKeriAid = '',
    this.xKeriOobi = '',
    this.xKeriRole = '',
  });

  factory JCardResponse.fromJson(Map<String, dynamic> json) {
    return JCardResponse(
      fullName: json['fn'] ?? '',
      familyName: json['family_name'] ?? '',
      givenName: json['given_name'] ?? '',
      org: json['org'] ?? '',
      title: json['title'] ?? '',
      email: json['email'] ?? '',
      tel: json['tel'] ?? '',
      note: json['note'] ?? '',
      uid: json['uid'] ?? '',
      xKeriAid: json['x-keri-aid'] ?? '',
      xKeriOobi: json['x-keri-oobi'] ?? '',
      xKeriRole: json['x-keri-role'] ?? '',
    );
  }
}

class ProfileResponse {
  final String fullName;
  final String familyName;
  final String givenName;
  final String org;
  final String title;
  final String email;
  final String tel;
  final String note;
  final String photo;
  final String uid;
  // Organization-specific fields (ADR-020)
  final String entityType;   // "individual" | "organization"
  final String orgName;
  final String orgType;      // e.g. "school", "business", "healthcare"
  final String jurisdiction; // free-text for now

  ProfileResponse({
    this.fullName = '',
    this.familyName = '',
    this.givenName = '',
    this.org = '',
    this.title = '',
    this.email = '',
    this.tel = '',
    this.note = '',
    this.photo = '',
    this.uid = '',
    this.entityType = '',
    this.orgName = '',
    this.orgType = '',
    this.jurisdiction = '',
  });

  factory ProfileResponse.fromJson(Map<String, dynamic> json) {
    return ProfileResponse(
      fullName: json['fn'] ?? '',
      familyName: json['family_name'] ?? '',
      givenName: json['given_name'] ?? '',
      org: json['org'] ?? '',
      title: json['title'] ?? '',
      email: json['email'] ?? '',
      tel: json['tel'] ?? '',
      note: json['note'] ?? '',
      photo: json['photo'] ?? '',
      uid: json['uid'] ?? '',
      entityType: json['entity_type'] ?? '',
      orgName: json['org_name'] ?? '',
      orgType: json['org_type'] ?? '',
      jurisdiction: json['jurisdiction'] ?? '',
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'fn': fullName,
      'family_name': familyName,
      'given_name': givenName,
      'org': org,
      'title': title,
      'email': email,
      'tel': tel,
      'note': note,
      'photo': photo,
      'uid': uid,
      if (entityType.isNotEmpty) 'entity_type': entityType,
      if (orgName.isNotEmpty) 'org_name': orgName,
      if (orgType.isNotEmpty) 'org_type': orgType,
      if (jurisdiction.isNotEmpty) 'jurisdiction': jurisdiction,
    };
  }
}

class ContactResponse {
  final String aid;
  final String alias;
  final String publicKey;
  final String oobiUrl;
  final bool verified;
  final String discoveredAt;
  final String status;

  // contactType: Identity Agent contact category (user-facing).
  // Values: "general" | "trusted" | "professional"
  final String contactType;

  // isWitness: KERI protocol flag — auto-managed by the backend.
  // True when this contact's Identity Agent is witnessing our key events.
  final bool isWitness;

  final JCardResponse? jcard;
  final String photo;

  /// What the contact published about itself, unverified: "individual" (a
  /// person) or "organization". Empty when the contact never said, which is
  /// neither kind.
  final String entityType;

  ContactResponse({
    required this.aid,
    required this.alias,
    required this.publicKey,
    required this.oobiUrl,
    required this.verified,
    required this.discoveredAt,
    this.status = '',
    this.contactType = 'general',
    this.isWitness = false,
    this.jcard,
    this.photo = '',
    this.entityType = '',
  });

  /// True only for a contact that said it is an organisation; a contact that
  /// said nothing is not assumed to be either.
  bool get isOrganisation => entityType == 'organization';

  bool get isAccepted => status == 'accepted';
  bool get isPendingInbound => status == 'pending_inbound';
  bool get isPendingOutbound => status == 'pending_outbound';
  bool get isRejected => status == 'rejected';

  String get displayName {
    if (jcard != null && jcard!.fullName.isNotEmpty) return jcard!.fullName;
    if (alias.isNotEmpty) return alias;
    return aid.length > 12 ? '${aid.substring(0, 12)}...' : aid;
  }

  factory ContactResponse.fromJson(Map<String, dynamic> json) {
    return ContactResponse(
      aid: json['aid'] ?? '',
      alias: json['alias'] ?? '',
      publicKey: json['public_key'] ?? '',
      oobiUrl: json['oobi_url'] ?? '',
      verified: json['verified'] ?? false,
      discoveredAt: json['discovered_at'] ?? '',
      status: json['status'] ?? '',
      contactType: json['contact_type'] ?? 'general',
      isWitness: json['is_witness'] ?? false,
      jcard: json['jcard'] != null ? JCardResponse.fromJson(json['jcard']) : null,
      photo: json['photo'] ?? '',
      entityType: json['entity_type'] ?? '',
    );
  }
}

class ContactsListResponse {
  final List<ContactResponse> contacts;
  final int count;

  ContactsListResponse({required this.contacts, required this.count});

  factory ContactsListResponse.fromJson(Map<String, dynamic> json) {
    return ContactsListResponse(
      contacts: (json['contacts'] as List<dynamic>?)?.map((c) => ContactResponse.fromJson(c)).toList() ?? [],
      count: json['count'] ?? 0,
    );
  }
}

/// Something another agent told this one.
///
/// Distinct from the other three things on the alerts screen, which are all
/// requests for the user's approval. A notification is not asking for anything
/// — it is telling them something, possibly something with a deadline.
class NotificationRecord {
  final String id;
  final String fromAid;
  final String kind;

  /// info | warning | critical. Decided by the sender, because only the sender
  /// knows whether this is a receipt or a deadline.
  final String severity;
  final String title;
  final String body;

  /// unread | read | dismissed.
  final String status;
  final String receivedAt;

  const NotificationRecord({
    required this.id,
    this.fromAid = '',
    this.kind = '',
    this.severity = 'info',
    this.title = '',
    this.body = '',
    this.status = 'unread',
    this.receivedAt = '',
  });

  bool get isUnread => status == 'unread';
  bool get isCritical => severity == 'critical';

  factory NotificationRecord.fromJson(Map<String, dynamic> json) {
    return NotificationRecord(
      id: json['id'] ?? '',
      fromAid: json['from_aid'] ?? '',
      kind: json['kind'] ?? '',
      severity: json['severity'] ?? 'info',
      title: json['title'] ?? '',
      body: json['body'] ?? '',
      status: json['status'] ?? 'unread',
      receivedAt: json['received_at'] ?? '',
    );
  }
}

class AlertsResponse {
  final List<ContactResponse> alerts;
  final List<PendingRequestResponse> pendingRequests;
  final List<CredentialRecord> pendingCredentials;

  /// Unread notifications. Defaulted rather than required, so an older backend
  /// that does not send the key still constructs.
  final List<NotificationRecord> notifications;

  /// The contacts count, not a total — kept with its original meaning because
  /// changing it would silently alter every caller that passes it on. Callers
  /// wanting a total use [totalCount].
  final int count;

  AlertsResponse({
    required this.alerts,
    this.pendingRequests = const [],
    this.pendingCredentials = const [],
    this.notifications = const [],
    required this.count,
  });

  int get totalCount =>
      alerts.length + pendingRequests.length + pendingCredentials.length + notifications.length;

  factory AlertsResponse.fromJson(Map<String, dynamic> json) {
    return AlertsResponse(
      alerts: (json['alerts'] as List<dynamic>?)?.map((c) => ContactResponse.fromJson(c)).toList() ?? [],
      pendingRequests: (json['pending_requests'] as List<dynamic>?)?.map((p) => PendingRequestResponse.fromJson(p)).toList() ?? [],
      pendingCredentials: (json['pending_credentials'] as List<dynamic>?)?.map((c) => CredentialRecord.fromJson(c as Map<String, dynamic>)).toList() ?? [],
      notifications: (json['notifications'] as List<dynamic>?)?.map((n) => NotificationRecord.fromJson(n as Map<String, dynamic>)).toList() ?? [],
      count: json['count'] ?? 0,
    );
  }
}

class PendingRequestResponse {
  final String aid;
  final String oobiUrl;
  final String alias;
  final String errorReason;
  final String receivedAt;
  final String expiresAt;

  PendingRequestResponse({
    required this.aid,
    required this.oobiUrl,
    this.alias = '',
    required this.errorReason,
    required this.receivedAt,
    this.expiresAt = '',
  });

  String get displayName {
    if (alias.isNotEmpty) return alias;
    return aid.length > 12 ? '${aid.substring(0, 12)}...' : aid;
  }

  factory PendingRequestResponse.fromJson(Map<String, dynamic> json) {
    return PendingRequestResponse(
      aid: json['aid'] ?? '',
      oobiUrl: json['oobi_url'] ?? '',
      alias: json['alias'] ?? '',
      errorReason: json['error_reason'] ?? '',
      receivedAt: json['received_at'] ?? '',
      expiresAt: json['expires_at'] ?? '',
    );
  }
}

class TaskRecord {
  final String id;
  final String type;
  final String status; // pending | in_progress | completed | failed
  final String contactAid;
  final int progress; // 0–100
  final String detail;
  final String createdAt;
  final String updatedAt;

  TaskRecord({
    required this.id,
    required this.type,
    this.status = 'pending',
    this.contactAid = '',
    this.progress = 0,
    this.detail = '',
    this.createdAt = '',
    this.updatedAt = '',
  });

  factory TaskRecord.fromJson(Map<String, dynamic> json) {
    return TaskRecord(
      id: json['id'] ?? '',
      type: json['type'] ?? '',
      status: json['status'] ?? 'pending',
      contactAid: json['contact_aid'] ?? '',
      progress: json['progress'] ?? 0,
      detail: json['detail'] ?? '',
      createdAt: json['created_at'] ?? '',
      updatedAt: json['updated_at'] ?? '',
    );
  }
}

class TasksResponse {
  final List<TaskRecord> tasks;
  final int count;

  TasksResponse({required this.tasks, required this.count});

  factory TasksResponse.fromJson(Map<String, dynamic> json) {
    return TasksResponse(
      tasks: (json['tasks'] as List<dynamic>?)?.map((t) => TaskRecord.fromJson(t)).toList() ?? [],
      count: json['count'] ?? 0,
    );
  }
}

class ResolvedContactResponse {
  final bool resolved;
  final String aid;
  final String publicKey;
  final String alias;
  final String oobiUrl;
  final int eventCount;
  final String created;
  final bool kelVerified;
  final JCardResponse? jcard;
  final String photo;

  ResolvedContactResponse({
    required this.resolved,
    required this.aid,
    required this.publicKey,
    this.alias = '',
    required this.oobiUrl,
    this.eventCount = 0,
    this.created = '',
    this.kelVerified = false,
    this.jcard,
    this.photo = '',
  });

  String get displayName {
    if (jcard != null && jcard!.fullName.isNotEmpty) return jcard!.fullName;
    if (alias.isNotEmpty) return alias;
    return aid.length > 12 ? '${aid.substring(0, 12)}...' : aid;
  }

  factory ResolvedContactResponse.fromJson(Map<String, dynamic> json) {
    return ResolvedContactResponse(
      resolved: json['resolved'] ?? false,
      aid: json['aid'] ?? '',
      publicKey: json['public_key'] ?? '',
      alias: json['alias'] ?? '',
      oobiUrl: json['oobi_url'] ?? '',
      eventCount: json['event_count'] ?? 0,
      created: json['created'] ?? '',
      kelVerified: json['kel_verified'] ?? false,
      jcard: json['jcard'] != null ? JCardResponse.fromJson(json['jcard']) : null,
      photo: json['photo'] ?? '',
    );
  }
}

enum CoreConnectionState {
  disconnected,
  connecting,
  connected,
  error,
}

/// One label→value row from a scan preview (a requested disclosure, a reference
/// field, …). Mirrors the Go `PreviewDetail`.
class ScanPreviewDetail {
  final String label;
  final String value;

  const ScanPreviewDetail({required this.label, this.value = ''});

  factory ScanPreviewDetail.fromJson(Map<String, dynamic> json) =>
      ScanPreviewDetail(
        label: json['label']?.toString() ?? '',
        value: json['value']?.toString() ?? '',
      );
}

/// The type-agnostic consent preview returned by `POST /api/scan/decode`. The
/// scanner is a dumb router: the backend fetches the Ask, reads its action `t`,
/// and returns this generic preview from the registered handler (login,
/// add-contact, present/receive-credential, …). One consent screen renders every
/// action type. Mirrors the Go `GenericPreview`.
class ScanDecodeResult {
  final int t; // action discriminator (1=login, 2=add_contact, …)
  final String action; // "login" | "add_contact" | …
  final String title; // "Sign-in request", "Contact request"
  final String subtitle; // audience / who is asking

  /// What is asked in a few words, "Create AI agent", where the asker gave it.
  final String requestName;
  final String counterparty; // AID or display name of the asker
  final String counterpartyName; // clean display name of the asker, when known
  final String counterpartyAvatar; // asker's picture as a data URL, when known
  final List<ScanPreviewDetail> details; // fields being shared, reference rows
  final List<String> tierOptions; // e.g. add-contact: general/trusted/professional
  final String defaultTier;
  final String warning; // amber caution line, if any

  /// What the person is asked to sign, for an Ask that asks for a signature
  /// (action 6, ADR-080); null for every other. It is shown as what they are
  /// signing and never filed among [details], the data they share: approving it
  /// shares nothing.
  final ScanPreviewStatement? statement;

  /// Digest of the exact Ask bytes this preview describes. Pass it back to
  /// [CoreService.scanExecute] so the core can prove it is acting on the
  /// request the user actually approved.
  final String askDigest;

  const ScanDecodeResult({
    required this.t,
    required this.action,
    this.title = '',
    this.subtitle = '',
    this.requestName = '',
    this.counterparty = '',
    this.counterpartyName = '',
    this.counterpartyAvatar = '',
    this.details = const [],
    this.tierOptions = const [],
    this.defaultTier = '',
    this.warning = '',
    this.statement,
    this.askDigest = '',
  });

  factory ScanDecodeResult.fromJson(Map<String, dynamic> json) {
    return ScanDecodeResult(
      t: (json['t'] as num?)?.toInt() ?? 0,
      action: json['action']?.toString() ?? '',
      title: json['title']?.toString() ?? '',
      subtitle: json['subtitle']?.toString() ?? '',
      requestName: json['request_name']?.toString() ?? '',
      counterparty: json['counterparty']?.toString() ?? '',
      counterpartyName: json['counterparty_name']?.toString() ?? '',
      counterpartyAvatar: json['counterparty_avatar']?.toString() ?? '',
      details: (json['details'] as List<dynamic>?)
              ?.map((e) => ScanPreviewDetail.fromJson(e as Map<String, dynamic>))
              .toList() ??
          const [],
      tierOptions: (json['tier_options'] as List<dynamic>?)
              ?.map((e) => e.toString())
              .toList() ??
          const [],
      defaultTier: json['default_tier']?.toString() ?? '',
      warning: json['warning']?.toString() ?? '',
      statement: json['statement'] is Map<String, dynamic>
          ? ScanPreviewStatement.fromJson(json['statement'] as Map<String, dynamic>)
          : null,
      askDigest: json['ask_digest']?.toString() ?? '',
    );
  }
}

/// A statement shown to be signed (the Go `PreviewStatement`): a registered
/// form's reading ([rows], possibly none) beside the exact text ([verbatim]),
/// which is what is signed.
class ScanPreviewStatement {
  final String heading; // "Your approval of a decision"
  final String form; // the registered form's name, or '' for plain text
  final List<ScanPreviewDetail> rows;
  final String verbatim;
  final String signerNote; // "Only your signature makes … count this as yours."

  const ScanPreviewStatement({
    required this.heading,
    this.form = '',
    this.rows = const [],
    required this.verbatim,
    this.signerNote = '',
  });

  factory ScanPreviewStatement.fromJson(Map<String, dynamic> json) =>
      ScanPreviewStatement(
        heading: json['heading']?.toString() ?? '',
        form: json['form']?.toString() ?? '',
        rows: (json['rows'] as List<dynamic>?)
                ?.map((e) => ScanPreviewDetail.fromJson(e as Map<String, dynamic>))
                .toList() ??
            const [],
        verbatim: json['verbatim']?.toString() ?? '',
        signerNote: json['signer_note']?.toString() ?? '',
      );
}

/// The contacts an agent's watcher cross-checks key logs with.
class WatcherPeers {
  /// The accepted contacts the owner chose to be asked.
  final List<String> aids;

  /// Whether peer cross-checks are on at all.
  final bool enabled;

  /// The most contacts that can be chosen.
  final int max;

  const WatcherPeers({required this.aids, required this.enabled, required this.max});

  factory WatcherPeers.fromJson(Map<String, dynamic> json) => WatcherPeers(
        aids: List<String>.from(json['aids'] ?? const []),
        enabled: json['enabled'] ?? true,
        max: json['max'] ?? 0,
      );
}

class CoreService {
  final String baseUrl;
  final http.Client _client;

  /// Builds a client for an agent.
  ///
  /// [ownerSeed] is what lets this talk to an agent running on hardware you
  /// rent. There, you are remote by definition, so every owner endpoint answers
  /// "sign this request with the owner key" — and without a seed to sign with,
  /// such an Identity Agent is correctly locked and unusable by the person who
  /// owns it.
  ///
  /// Left out, requests go unsigned. That is right for an agent on the machine
  /// you are sitting at, which recognises a local request as its owner's, and
  /// it keeps every existing caller working unchanged.
  ///
  /// Signing is applied at the transport rather than per request, so a call
  /// added tomorrow is signed without anybody remembering to sign it.
  /// A factory, because it chooses between two clients: the owner's signing
  /// client, or the one [TheAgentThisAppTalksTo.theAgent] decides.
  /// [inner] replaces the transport underneath, never the proving. A test can
  /// stand in for the network and still cannot make this send unsigned: which
  /// wrapper goes on top is decided in one place and not here.
  factory CoreService({
    String? baseUrl,
    Future<Uint8List?> Function()? ownerSeed,
    Future<OwnerKey?> Function()? ownerKey,
    Future<void> Function()? onStaleKeyState,
    Future<Uint8List?> Function()? postQuantumSeed,
    KeyMath? keyMath,
    String? ownerAid,
    String agentAid = '',
    http.Client? inner,
  }) {
    // The agent, which is this machine's core in the ordinary case and a
    // different machine when this installation is only the front end.
    final origin = baseUrl ?? TheAgentThisAppTalksTo.origin;

    // In controller mode this machine signs as ITSELF, and does so even when a
    // seed was handed in. That looks like ignoring the caller and is the safe
    // direction: an installation holding the identity's key is not a
    // controller, so a seed here is a mistake — and honouring it would sign as
    // the OWNER, granting everything the controller gate exists to hold back.
    // Signing as the controller grants controller authority, which is what this
    // machine actually has.
    //
    // Everything except the seed case is decided in one place, shared with
    // every other service, because a service that answered "where" and "what
    // signs it" differently from this one would reach the local core in
    // controller mode and report no problem.
    if ((ownerSeed == null && ownerKey == null) || AgentConfig.isAController) {
      return CoreService._(origin,
          TheAgentThisAppTalksTo.theAgent(origin: origin, inner: inner), keyMath);
    }
    return CoreService._(
      origin,
      OwnerSigningClient(
          agentOrigin: origin,
          ownerSeed: ownerSeed,
          ownerKey: ownerKey,
          onStaleKeyState: onStaleKeyState,
          postQuantumSeed: postQuantumSeed,
          keyMath: keyMath,
          ownerAid: ownerAid,
          agentAid: agentAid,
          inner: inner),
      keyMath,
    );
  }

  CoreService._(this.baseUrl, this._client, [this._keyMath]);

  final KeyMath? _keyMath;

  /// The client this service sends with, for callers that talk to the same
  /// agent about something this class does not cover.
  ///
  /// Exposed rather than letting them build their own, because what is in here
  /// is not a plain client: it signs as the owner, or signs as this machine
  /// when the app is a controller. A caller that made its own would send
  /// unsigned requests to an agent that correctly refuses them, and the reason
  /// would not be visible anywhere.
  http.Client get client => _client;

  Future<HealthResponse> getHealth() async {
    final response = await _client.get(
      Uri.parse('$baseUrl/api/health'),
    );

    if (response.statusCode == 200) {
      return HealthResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Health check failed: ${response.statusCode}');
    }
  }

  Future<CoreInfoResponse> getInfo() async {
    final response = await _client.get(
      Uri.parse('$baseUrl/api/info'),
    );

    if (response.statusCode == 200) {
      return CoreInfoResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Info request failed: ${response.statusCode}');
    }
  }

  Future<IdentityResponse> getIdentity() async {
    final response = await _client.get(
      Uri.parse('$baseUrl/api/identity'),
    );

    if (response.statusCode == 200) {
      return IdentityResponse.fromJson(jsonDecode(response.body));
    }
    // A refusal is not the same answer as "there is nothing here yet", and
    // callers were unable to tell them apart.
    //
    // A fresh agent you are entitled to set up answers 200 with initialized
    // false. An agent that exists and is not yours answers 403. Both arrived as
    // the same exception, and every caller treated it as the first — so somebody
    // opening an agent that was not theirs was shown "Create my identity", and
    // the button then failed with a refusal they had been given no reason to
    // expect.
    if (response.statusCode == 401 || response.statusCode == 403) {
      throw const AgentNotYoursException();
    }
    throw Exception('Identity request failed: ${response.statusCode}');
  }

  /// Signs the founding of an identity that already exists here.
  ///
  /// THE REASON THIS IS NEEDED. Founding is two acts: the identity is created,
  /// and then it is signed. Anything between them can fail — a timeout, the
  /// application killed, a machine that went to sleep — and what is left is an
  /// identity nobody can verify. Given the words it was founded from that is
  /// fixable, because the bytes it was made from are kept and can be signed
  /// again.
  ///
  /// Idempotent in the way that matters: a signature over the same bytes by the
  /// same key is the same signature, so doing it twice changes nothing.
  ///
  /// TWO SHAPES, AND THE ONE THAT MATTERS IS THE SECOND. An agent with the key
  /// engine beside it answers with the engine's own events and puts the bytes
  /// in a separate list, aligned by position, with the sequence number as text.
  /// An agent whose engine is embedded answers with its own records, carrying
  /// the bytes on each event and the sequence as a number. The first version of
  /// this read only the second shape and therefore failed every time, because
  /// founding needs the engine and so only ever meets the first.
  ///
  /// [seed] is the BIP39 seed of the recovery phrase. What is signed is checked
  /// to be the founding that phrase makes, by the one builder that
  /// TheKeyInForce.finishStrandedEvents uses
  /// ([theStoredFoundingThisPhraseWouldHaveMade]: the plain founding and the two
  /// shapes the old /api/inception stored, each exactly), so the same founding
  /// gets the same answer here and there. One that is not that comes back as an
  /// [AStoredEventIsNotTheOneExpected], never signed.
  ///
  /// [ownerAid] must come from this device's own record of who the person named
  /// as owner, never from a core response (the parsers in this file read an
  /// `owner_aid` from core JSON: not those). [witnesses] are the witnesses and
  /// threshold this device knows the identity has, if it knows them; the
  /// founding must carry exactly those.
  Future<void> signTheFoundingOf(String aid, Uint8List seed,
      {String? ownerAid, WitnessSet? witnesses}) async {
    final res = await _client.get(Uri.parse('$baseUrl/api/kel?name=$aid'));
    if (res.statusCode != 200) {
      throw Exception('could not read this identity\'s founding event to sign '
          'it (${res.statusCode})');
    }
    final body = jsonDecode(res.body);
    if (body is! Map<String, dynamic>) {
      throw Exception('this identity\'s key history could not be read');
    }
    final events = body['kel'];
    if (events is! List || events.isEmpty) {
      throw Exception('this identity has no founding event to sign');
    }

    // REFUSED RATHER THAN GUESSED. Neither shape promises an order, and signing
    // the wrong event fails at the agent with a complaint about the signature —
    // which sends somebody looking at the signing rather than at the choosing.
    final at = events.indexWhere((e) => e is Map && _isTheFounding(e));
    if (at < 0) {
      throw Exception('this identity\'s key history does not contain a founding '
          'event, so there is nothing here to sign');
    }

    final founding = events[at] as Map;
    var rawBytesB64 = (founding['raw_bytes_b64'] ?? '').toString();
    if (rawBytesB64.isEmpty) {
      // The other shape: a list beside the events, aligned by position.
      final beside = body['raw_events_b64'];
      if (beside is List && at < beside.length) {
        rawBytesB64 = (beside[at] ?? '').toString();
      }
    }
    if (rawBytesB64.isEmpty) {
      throw Exception('this identity\'s founding event was stored without the '
          'bytes it was made from, so no signature over it can be checked');
    }
    final km = _keyMath;
    if (km == null) {
      throw StateError('this app has not given the client the core\'s key '
          'arithmetic (KeyMath), so it cannot check the founding before '
          'signing it, and signs nothing');
    }
    final stored = await parseTheStoredEvent(km, rawBytesB64);
    final expected = await theStoredFoundingThisPhraseWouldHaveMade(km, seed, stored,
        ownerAid: ownerAid, witnesses: witnesses);
    final signingSeed = KeyManager.signingSeed(seed, index: 0);
    try {
      await signAndRecordEvent(_client, baseUrl,
          aid: aid,
          sequenceNumber: 0,
          rawBytesB64: rawBytesB64,
          signingSeed: signingSeed,
          what: 'the founding of this identity',
          km: km,
          expected: expected);
    } finally {
      signingSeed.fillRange(0, signingSeed.length, 0);
    }
  }

  /// Whether an event is the founding one, in either shape.
  ///
  /// The sequence arrives as a number from one and as text from the other, and
  /// Dart does not treat those as equal — which is how the first version of
  /// this matched nothing and fell back to whatever was first in the list.
  static bool _isTheFounding(Map e) {
    final n = e['sequence_number'];
    if (n is int) return n == 0;
    final s = (e['s'] ?? e['sequence_number'] ?? '').toString();
    // KERI writes the sequence as hexadecimal, so the founding is "0" — and
    // "00" and "0x0" are the same event written differently.
    return s.isNotEmpty && int.tryParse(s.replaceFirst('0x', ''), radix: 16) == 0;
  }

  Future<OobiResponse> getOobi({String? action}) async {
    final uri = Uri.parse('$baseUrl/api/oobi').replace(
      queryParameters: action != null ? {'action': action} : null,
    );
    final response = await _client.get(uri);
    if (response.statusCode == 200) {
      return OobiResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('OOBI request failed: ${response.statusCode}');
    }
  }

  /// Hands the core a candidate bundle of the publisher's list of accepted
  /// software. The core asks the publisher's witnesses for the publisher's
  /// latest state itself, checks the bundle against it and against what this
  /// core has already accepted, and only then uses the list (ADR-078). The app
  /// that fetched the bundle decides nothing, so this may be called with any
  /// bundle, as often as wanted.
  Future<MeasurementListVerdict> submitMeasurementList(Uint8List bundle) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/measurement-list'),
      headers: {'Content-Type': 'application/json'},
      body: bundle,
    );
    RootSeedRefused.throwIfRefused(response);
    Map<String, dynamic> body;
    try {
      body = jsonDecode(response.body) as Map<String, dynamic>;
    } on FormatException {
      body = const {};
    }
    return MeasurementListVerdict.fromResponse(response.statusCode, body);
  }

  /// Asks a machine this identity owns, through the local agent.
  ///
  /// A remote machine cannot tell who is calling from the connection alone,
  /// and it should not try: the answer is that the local agent — which holds
  /// this identity's key and already has a relationship with that machine —
  /// seals the request, and the machine replays it through its own router as
  /// though it had arrived locally.
  ///
  /// So an app needs no cryptography of its own. It states the request it
  /// wants made and which machine to make it to, and everything else happens
  /// one process away on the same device.
  ///
  /// This is deliberately the ONLY way this client talks to a machine it does
  /// not run on. A second path — signing a plain request and sending it
  /// directly — would be a parallel way of saying the same thing, and the two
  /// would drift apart in what they permit.
  Future<http.Response> sealedRequest({
    required String toAid,
    required String path,
    /// Which identity of this owner's is speaking.
    ///
    /// A machine is adopted by a PAIRWISE identity, and it only recognises that
    /// one as its owner — so a request sent as the root would be refused by a
    /// machine that has never heard of it. Left empty, the agent falls back to
    /// its own identity, which is right for anything adopted before this and
    /// wrong for everything after.
    String? fromAid,
    String method = 'GET',
    List<int>? body,
  }) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/sealed/send'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'to_aid': toAid,
        if (fromAid != null && fromAid.isNotEmpty) 'from_aid': fromAid,
        'method': method,
        'path': path,
        if (body != null) 'body_b64': base64Encode(body),
      }),
    );
    if (response.statusCode != 200) {
      // The local agent refused to send it. Never retried in the clear: a
      // fallback that quietly works is one anybody can force by breaking this
      // path, which would undo the whole point of it.
      throw Exception(
          'Could not reach that machine privately: ${response.statusCode}');
    }
    final envelope = jsonDecode(response.body) as Map<String, dynamic>;
    final bodyB64 = (envelope['body_b64'] ?? '') as String;
    return http.Response(
      bodyB64.isEmpty ? '' : utf8.decode(base64Decode(bodyB64)),
      (envelope['status'] ?? 502) as int,
    );
  }

  /// What an agent's trust rests on, as one document.
  ///
  /// The facts live in three places in the core because they answer three
  /// different questions there. This is the one call a screen makes.
  ///
  /// Pass [ofAgentAid] to ask a machine this identity owns rather than the
  /// agent on this device. Same document either way, so one screen renders
  /// both — which matters, because a person comparing their laptop with their
  /// black box should not be reading two different reports.
  Future<AttestationLineageDto> attestationLineage({
    String? ofAgentAid,
    String? asOwnerAid,
  }) async {
    const path = '/api/security/lineage';
    final response = ofAgentAid == null
        ? await _client.get(Uri.parse('$baseUrl$path'))
        : await sealedRequest(
            toAid: ofAgentAid, path: path, fromAid: asOwnerAid);
    if (response.statusCode != 200) {
      throw Exception(
          'Could not read this agent\'s attestation: ${response.statusCode}');
    }
    return AttestationLineageDto.fromJson(
        jsonDecode(response.body) as Map<String, dynamic>);
  }

  /// The machines this identity has adopted.
  ///
  /// An agent that has adopted nothing answers with an empty list, which is an
  /// answer rather than a failure — a person who owns no machines yet should
  /// see "none yet", not an error, and the caller cannot tell the two apart if
  /// this throws for both.
  Future<List<AdoptedAgent>> listAgents() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/agents'));
    if (response.statusCode != 200) {
      throw Exception('Could not list this identity\'s machines: ${response.statusCode}');
    }
    final body = jsonDecode(response.body) as Map<String, dynamic>;
    final raw = (body['agents'] as List?) ?? const [];
    return raw
        .whereType<Map<String, dynamic>>()
        .map(AdoptedAgent.fromJson)
        .toList(growable: false);
  }

  /// Stops listing a machine. Does NOT revoke its delegation — that was issued
  /// in a published key event log and the machine can still sign under it.
  Future<void> forgetAgent(String aid) async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/agents/$aid'));
    if (response.statusCode != 200) {
      throw Exception('Could not forget that machine: ${response.statusCode}');
    }
  }

  /// Gives a machine a name its owner chose.
  Future<void> labelAgent(String aid, String label) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/agents/$aid/label'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'label': label}),
    );
    if (response.statusCode != 200) {
      throw Exception('Could not rename that machine: ${response.statusCode}');
    }
  }

  /// The contacts this agent's watcher cross-checks key logs with, whether peer
  /// cross-checks are on, and the most that can be chosen.
  ///
  /// Owner-only on the agent: asking a contact tells it whom this agent is
  /// checking on, so who is asked is the owner's choice. None is asked until
  /// the owner has chosen it.
  Future<WatcherPeers> getWatcherPeers() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/watcher/peers'));
    if (response.statusCode != 200) {
      throw Exception('Could not read the watcher peers: ${response.statusCode}');
    }
    return WatcherPeers.fromJson(jsonDecode(response.body));
  }

  /// Replaces the contacts the watcher cross-checks with. Each must be an
  /// accepted contact and there can be at most [WatcherPeers.max]; otherwise the
  /// agent refuses and keeps what was chosen before.
  Future<WatcherPeers> setWatcherPeers(List<String> contactAids) async {
    final response = await _client.put(
      Uri.parse('$baseUrl/api/watcher/peers'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'aids': contactAids}),
    );
    if (response.statusCode != 200) {
      throw Exception('Could not choose the watcher peers: ${response.statusCode}');
    }
    return WatcherPeers.fromJson(jsonDecode(response.body));
  }

  Future<ContactsListResponse> getContacts() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/contacts'));
    if (response.statusCode == 200) {
      return ContactsListResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Contacts request failed: ${response.statusCode}');
    }
  }

  Future<ResolvedContactResponse> resolveOobiContact({required String oobiUrl}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/contacts/resolve'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'oobi_url': oobiUrl}),
    );
    if (response.statusCode == 200) {
      return ResolvedContactResponse.fromJson(jsonDecode(response.body));
    } else {
      final body = jsonDecode(response.body);
      final refused = ContactRefusedForDuplicity.fromResponse(response.statusCode, body);
      if (refused != null) throw refused;
      throw Exception(body['error'] ?? 'OOBI resolution failed: ${response.statusCode}');
    }
  }

  Future<ContactResponse> addContact({required String oobiUrl, String? alias, bool trusted = false}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/contacts'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'oobi_url': oobiUrl, if (alias != null) 'alias': alias, 'trusted': trusted}),
    );
    if (response.statusCode == 201) {
      return ContactResponse.fromJson(jsonDecode(response.body));
    } else {
      final body = jsonDecode(response.body);
      final refused = ContactRefusedForDuplicity.fromResponse(response.statusCode, body);
      if (refused != null) throw refused;
      throw Exception(body['error'] ?? 'Add contact failed: ${response.statusCode}');
    }
  }

  Future<void> deleteContact(String aid) async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/contacts/$aid'));
    if (response.statusCode != 204) {
      throw Exception('Delete contact failed: ${response.statusCode}');
    }
  }

  Future<ContactResponse> acceptContact(String aid, {String contactType = 'general'}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/contacts/$aid/accept'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'contact_type': contactType}),
    );
    if (response.statusCode == 200) {
      return ContactResponse.fromJson(jsonDecode(response.body));
    } else {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Accept contact failed: ${response.statusCode}');
    }
  }

  Future<void> rejectContact(String aid) async {
    final response = await _client.post(Uri.parse('$baseUrl/api/contacts/$aid/reject'));
    if (response.statusCode != 200) {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Reject contact failed: ${response.statusCode}');
    }
  }

  Future<ContactResponse> updateContact(String aid, {String? contactType, String? alias}) async {
    final body = <String, dynamic>{};
    if (contactType != null) body['contact_type'] = contactType;
    if (alias != null) body['alias'] = alias;
    final response = await _client.put(
      Uri.parse('$baseUrl/api/contacts/$aid'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (response.statusCode == 200) {
      return ContactResponse.fromJson(jsonDecode(response.body));
    } else {
      final err = jsonDecode(response.body);
      throw Exception(err['error'] ?? 'Update contact failed: ${response.statusCode}');
    }
  }

  Future<TasksResponse> getTasks() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/tasks'));
    if (response.statusCode == 200) {
      return TasksResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Tasks request failed: ${response.statusCode}');
    }
  }

  Future<AlertsResponse> getAlerts() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/alerts'));
    if (response.statusCode == 200) {
      return AlertsResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Alerts request failed: ${response.statusCode}');
    }
  }

  /// Marks a notification read or dismissed.
  ///
  /// Read and dismissed are separate on purpose: having seen something urgent
  /// is not the same as having dealt with it.
  Future<void> setNotificationStatus(String id, String status) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/notifications/status'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'id': id, 'status': status}),
    );
    if (response.statusCode != 200) {
      throw Exception('Failed to update notification: ${response.statusCode}');
    }
  }

  Future<Map<String, dynamic>> getTunnelSettings() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/settings/tunnel'));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      throw Exception('Failed to get tunnel settings: ${response.statusCode}');
    }
  }

  Future<Map<String, dynamic>> saveTunnelSettings({
    required String provider,
    String? ngrokAuthToken,
    String? cloudflareTunnelToken,
  }) async {
    final response = await _client.put(
      Uri.parse('$baseUrl/api/settings/tunnel'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'provider': provider,
        if (ngrokAuthToken != null) 'ngrok_auth_token': ngrokAuthToken,
        if (cloudflareTunnelToken != null) 'cloudflare_tunnel_token': cloudflareTunnelToken,
      }),
    );
    if (response.statusCode != 200) {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Save settings failed: ${response.statusCode}');
    }
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  // ── Reachability: how this Identity Agent is reached through a relay ──
  //
  // Public or private is the identity's choice: mode 'relay' is a private
  // address, 'public' a public one, each at its own relay. Every call here is
  // the owner's.

  /// The reachability settings: the mode in force, whether it is the default,
  /// and the relays and name configured.
  Future<Map<String, dynamic>> getReachability() =>
      _reachability('GET', '/api/settings/reachability');

  /// The rule for a public name, as this core states it with the reachability
  /// settings. Throws if the core does not state one.
  Future<PublicNameRule> getPublicNameRule() async =>
      PublicNameRule.fromJson((await getReachability())['public_name_rule']);

  /// Saves reachability and applies it at once: the relay is brought up again
  /// in the new mode, at the new relay or with the new name. The answer's
  /// `relay` says what came of it (see [getRelayStatus]).
  ///
  /// A field left null is left as it is; an empty [mode] goes back to the
  /// default.
  Future<Map<String, dynamic>> saveReachability({
    String? mode,
    String? relayOperator,
    String? publicRelayOperator,
    String? publicRelayName,
  }) =>
      _reachability('PUT', '/api/settings/reachability', {
        if (mode != null) 'mode': mode,
        if (relayOperator != null) 'relay_operator': relayOperator,
        if (publicRelayOperator != null)
          'public_relay_operator': publicRelayOperator,
        if (publicRelayName != null) 'public_relay_name': publicRelayName,
      });

  /// How this Identity Agent is reached through its relay right now: `mode`,
  /// `state` (off, connecting, active or failed), `url`, `addresses`, and when
  /// something went wrong `reason` in plain words with `reason_code` (taken,
  /// reserved, quota, invalid_name, no_name, unreachable, ...).
  Future<Map<String, dynamic>> getRelayStatus() =>
      _reachability('GET', '/api/settings/reachability/relay');

  /// Gives the public name back to the relay, and forgets it.
  Future<Map<String, dynamic>> releasePublicName() =>
      _reachability('POST', '/api/settings/reachability/name/release');

  /// The custom domains asked for, each `waiting_for_dns` (with the TXT record
  /// still to add) or `active`.
  Future<List<Map<String, dynamic>>> listCustomDomains() async {
    final out =
        await _reachability('GET', '/api/settings/reachability/domains');
    return ((out['domains'] as List?) ?? const [])
        .cast<Map<String, dynamic>>();
  }

  /// Asks the public relay to serve [domain], and returns the exact DNS record
  /// to add: `txt_name` and `txt_value`.
  Future<Map<String, dynamic>> requestCustomDomain(String domain) =>
      _reachability('POST', '/api/settings/reachability/domains',
          {'domain': domain});

  /// Asks the relay to check the DNS record. Once it holds, the answer's
  /// `state` is `active` and `url` is the domain's address; until then this
  /// throws, saying what the relay found.
  Future<Map<String, dynamic>> verifyCustomDomain(String domain) =>
      _reachability('POST', '/api/settings/reachability/domains/verify',
          {'domain': domain});

  /// Every reachability call ends in either the core's answer or an exception
  /// whose message a person can read: the core's own reason when it gave one,
  /// and otherwise plain words, never a route and a status code.
  Future<Map<String, dynamic>> _reachability(String method, String path,
      [Map<String, dynamic>? body]) async {
    final uri = Uri.parse('$baseUrl$path');
    final headers = {'Content-Type': 'application/json'};
    final encoded = body == null ? null : jsonEncode(body);
    final http.Response response;
    try {
      response = switch (method) {
        'GET' => await _client.get(uri),
        'PUT' => await _client.put(uri, headers: headers, body: encoded),
        _ => await _client.post(uri, headers: headers, body: encoded),
      };
    } on http.ClientException {
      throw Exception('Couldn\'t reach your Identity Agent. Is it running?');
    }
    Object? decoded;
    try {
      decoded = response.body.isEmpty ? null : jsonDecode(response.body);
    } on FormatException {
      decoded = null;
    }
    if (response.statusCode != 200) {
      final why = decoded is Map
          ? [decoded['error'], decoded['details']]
              .where((v) => v != null && '$v'.isNotEmpty)
              .join(': ')
          : '';
      throw Exception(why.isNotEmpty
          ? why
          : 'Your Identity Agent couldn\'t do that just now '
              '(it answered ${response.statusCode}). Try again in a moment.');
    }
    if (decoded is! Map) {
      throw Exception(
          'Your Identity Agent answered with something this app could not read.');
    }
    return decoded.cast<String, dynamic>();
  }

  Future<Map<String, dynamic>> getTunnelStatus() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/tunnel/status'));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      throw Exception('Failed to get tunnel status: ${response.statusCode}');
    }
  }

  Future<Map<String, dynamic>> restartTunnel() async {
    final response = await _client.post(Uri.parse('$baseUrl/api/tunnel/restart'));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Tunnel restart failed: ${response.statusCode}');
    }
  }

  Future<void> deletePendingRequest(String aid) async {
    final response = await _client.delete(
      Uri.parse('$baseUrl/api/pending-requests/${Uri.encodeComponent(aid)}'),
    );
    if (response.statusCode != 200) {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Failed to delete pending request');
    }
  }

  Future<void> resetAll() async {
    final response = await _client.post(Uri.parse('$baseUrl/api/reset'));
    if (response.statusCode != 200) {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Failed to reset');
    }
  }

  Future<Map<String, dynamic>> getEndpoint() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/endpoint'));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      throw Exception('Failed to get endpoint: ${response.statusCode}');
    }
  }

  Future<List<Map<String, dynamic>>> getActions() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/actions'));
    if (response.statusCode == 200) {
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      return List<Map<String, dynamic>>.from(body['actions'] ?? []);
    } else {
      throw Exception('Failed to get actions: ${response.statusCode}');
    }
  }

  Future<List<ShareAction>> getShareActions() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/share-actions'));
    if (response.statusCode == 200) {
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      final list = body['actions'] as List<dynamic>? ?? [];
      return list.map((e) => ShareAction.fromJson(e as Map<String, dynamic>)).toList();
    }
    throw Exception('Failed to get share actions: ${response.statusCode}');
  }

  Future<ShareAction> upsertShareAction(ShareAction action) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/share-actions'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(action.toJson()),
    );
    if (response.statusCode == 201 || response.statusCode == 200) {
      return ShareAction.fromJson(jsonDecode(response.body) as Map<String, dynamic>);
    }
    throw Exception('Failed to save share action: ${response.statusCode}');
  }

  Future<ShareAction> updateShareAction(String id, ShareAction action) async {
    final response = await _client.put(
      Uri.parse('$baseUrl/api/share-actions/$id'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(action.toJson()),
    );
    if (response.statusCode == 200) {
      return ShareAction.fromJson(jsonDecode(response.body) as Map<String, dynamic>);
    }
    throw Exception('Failed to update share action: ${response.statusCode}');
  }

  Future<void> deleteShareAction(String id) async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/share-actions/$id'));
    if (response.statusCode != 204) {
      throw Exception('Failed to delete share action: ${response.statusCode}');
    }
  }

  Future<ProfileResponse> getProfile() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/profile'));
    if (response.statusCode == 200) {
      return ProfileResponse.fromJson(jsonDecode(response.body));
    } else {
      throw Exception('Failed to get profile: ${response.statusCode}');
    }
  }

  /// Asks the agent for a freshly generated avatar without saving it, so the
  /// user can look at it and ask for another. Generation happens on the device.
  Future<String> generateAvatar() async {
    final response = await _client.post(Uri.parse('$baseUrl/api/profile/avatar/generate'));
    if (response.statusCode != 200) {
      throw Exception('Could not generate an avatar: ${response.body}');
    }
    return (jsonDecode(response.body) as Map<String, dynamic>)['avatar'] as String? ?? '';
  }

  /// Turns a photo into a drawing of itself. The image is processed by the
  /// local agent — no model download, no upload, nothing leaves the device.
  Future<String> stylizeAvatar(String imageBase64) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/profile/avatar/stylize'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'image': imageBase64}),
    );
    if (response.statusCode != 200) {
      throw Exception(_refusalWords(
          response, 'Could not draw that picture: ${response.statusCode}'));
    }
    return (jsonDecode(response.body) as Map<String, dynamic>)['avatar'] as String? ?? '';
  }

  Future<Map<String, dynamic>> saveProfile(ProfileResponse profile) async {
    final response = await _client.put(
      Uri.parse('$baseUrl/api/profile'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(profile.toJson()),
    );
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      throw Exception(_refusalWords(
          response, 'Failed to save profile: ${response.statusCode}'));
    }
  }

  /// The words of a refused request that a screen may show.
  ///
  /// A 400 is the Identity Agent telling a person what to change, and its
  /// reason is in the details: a picture that is too large says its size and
  /// the size a picture may be. Both parts are handed on. Any other status
  /// gives the title alone, because its details describe the Identity Agent's
  /// own state and are not written for a person. A call whose other refusals
  /// are written for a person too names their statuses in [alsoSaid]. An
  /// answer that is not the expected JSON gives [otherwise].
  static String _refusalWords(http.Response response, String otherwise,
      {Set<int> alsoSaid = const {}}) {
    try {
      final body = jsonDecode(response.body);
      if (body is Map) {
        final error = body['error'];
        final details = body['details'];
        if (error is String && error.isNotEmpty) {
          return [
            error,
            if ((response.statusCode == 400 ||
                    alsoSaid.contains(response.statusCode)) &&
                details is String &&
                details.isNotEmpty)
              details,
          ].join(': ');
        }
      }
    } on FormatException {
      // Not JSON: nothing in it is for a person.
    }
    return otherwise;
  }

  Future<Map<String, dynamic>> getLLMSettings() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/settings/llm'));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      throw Exception('Failed to get LLM settings: ${response.statusCode}');
    }
  }

  Future<void> saveLLMKey(String service, String apiKey) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/settings/llm'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'service': service, 'api_key': apiKey}),
    );
    if (response.statusCode != 200) {
      final body = jsonDecode(response.body);
      throw Exception(body['error'] ?? 'Failed to save key: ${response.statusCode}');
    }
  }

  Future<void> deleteLLMKey(String service) async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/settings/llm/$service'));
    if (response.statusCode != 200) {
      throw Exception('Failed to delete key: ${response.statusCode}');
    }
  }

  /// Asks the core to renew its self-attestation if it is due (half its
  /// cadence old). Called when the app returns to the foreground.
  Future<void> renewSelfAttestationIfDue() async {
    final response = await _client
        .post(Uri.parse('$baseUrl/api/security/attestation/refresh'));
    if (response.statusCode != 200) {
      throw Exception('Failed to renew self-attestation: ${response.statusCode}');
    }
  }

  Future<EnclaveStatusResponse> getEnclaveStatus() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/security/enclave'));
    if (response.statusCode != 200) {
      throw Exception('Failed to get enclave status: ${response.statusCode}');
    }
    return EnclaveStatusResponse.fromJson(jsonDecode(response.body));
  }

  // ── Guardianship ──────────────────────────────────────────────────────────

  Future<GuardianshipsListResponse> getGuardianships() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/guardianship'));
    if (response.statusCode == 200) {
      return GuardianshipsListResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to list guardianships: ${response.statusCode}');
  }

  Future<GuardianshipResponse> createGuardianship({
    required String type,
    required String dependentName,
    required String hostingType,
    String? dependentAid,
    String? hostingUrl,
    Map<String, dynamic>? emancipationTrigger,
    List<MultisigParticipantResponse>? multisigParticipants,
    int? multisigThreshold,
    Map<String, String>? metadata,
  }) async {
    final body = <String, dynamic>{
      'type': type,
      'dependent_name': dependentName,
      'hosting_type': hostingType,
    };
    if (dependentAid != null) body['dependent_aid'] = dependentAid;
    if (hostingUrl != null) body['hosting_url'] = hostingUrl;
    if (emancipationTrigger != null) body['emancipation_trigger'] = emancipationTrigger;
    if (multisigParticipants != null) {
      body['multisig_participants'] = multisigParticipants.map((p) => p.toJson()).toList();
    }
    if (multisigThreshold != null) body['multisig_threshold'] = multisigThreshold;
    if (metadata != null) body['metadata'] = metadata;

    final response = await _client.post(
      Uri.parse('$baseUrl/api/guardianship'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (response.statusCode == 201) {
      return GuardianshipResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception(jsonDecode(response.body)['error'] ?? 'Failed to create guardianship');
  }

  Future<GuardianshipResponse> getGuardianship(String id) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/guardianship/$id'));
    if (response.statusCode == 200) {
      return GuardianshipResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to get guardianship: ${response.statusCode}');
  }

  Future<GuardianshipResponse> updateGuardianship(String id, Map<String, dynamic> updates) async {
    final response = await _client.put(
      Uri.parse('$baseUrl/api/guardianship/$id'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(updates),
    );
    if (response.statusCode == 200) {
      return GuardianshipResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception(jsonDecode(response.body)['error'] ?? 'Failed to update guardianship');
  }

  Future<GuardianshipResponse> revokeGuardianship(String id) async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/guardianship/$id'));
    if (response.statusCode == 200) {
      return GuardianshipResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to revoke guardianship: ${response.statusCode}');
  }

  Future<GuardianshipResponse> emancipateGuardianship(String id) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/guardianship/$id/emancipate'),
      headers: {'Content-Type': 'application/json'},
    );
    if (response.statusCode == 200) {
      return GuardianshipResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception(jsonDecode(response.body)['error'] ?? 'Failed to emancipate guardianship');
  }

  // ── Credentials ─────────────────────────────────────────────────────────────

  // ── Built-in schema catalog ─────────────────────────────────────────────────

  Future<List<BuiltinSchema>> getBuiltinSchemas() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/schemas'));
    if (response.statusCode == 200) {
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      final list = data['schemas'] as List<dynamic>? ?? [];
      return list.map((e) => BuiltinSchema.fromJson(e as Map<String, dynamic>)).toList();
    } else {
      throw Exception('Failed to get schemas: ${response.statusCode}');
    }
  }

  Future<Map<String, dynamic>> issueCredential({
    required String schemaSaid,
    required String holderAid,
    required Map<String, String> claims,
    // edges: optional ACDC edge block for credential chaining.
    // Structure: {"<label>": {"n": "<parent-SAID>", "s": "<schema-SAID>"}}
    Map<String, dynamic>? edges,
  }) async {
    final body = <String, dynamic>{
      'schema_said': schemaSaid,
      'holder_aid': holderAid,
      'claims': claims,
    };
    if (edges != null) body['edges'] = edges;
    final response = await _client.post(
      Uri.parse('$baseUrl/api/credential/issue'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (response.statusCode == 201) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    refusedByTheCore(response, 'Credential issuance failed');
  }

  /// Verify a credential and walk its ACDC edges chain.
  /// Pass [acdcSaid] to look up from local store, or [acdcJsonB64] for an external credential.
  /// Returns {valid, chain: [{said, schema_said, issuer_aid, checks, errors, valid, edge_label}], warnings, errors}.
  Future<Map<String, dynamic>> verifyCredentialChain({
    String? acdcSaid,
    String? acdcJsonB64,
  }) async {
    final reqBody = <String, dynamic>{};
    if (acdcSaid != null) reqBody['acdc_said'] = acdcSaid;
    if (acdcJsonB64 != null) reqBody['acdc_json_b64'] = acdcJsonB64;
    final response = await _client.post(
      Uri.parse('$baseUrl/api/credentials/verify'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(reqBody),
    );
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      final err = jsonDecode(response.body) as Map<String, dynamic>;
      throw Exception(err['error'] ?? 'Verification failed: ${response.statusCode}');
    }
  }

  Future<List<CredentialRecord>> getCredentials({String? role, String? status}) async {
    var uri = Uri.parse('$baseUrl/api/credentials');
    final params = <String, String>{};
    if (role != null && role.isNotEmpty) params['role'] = role;
    if (status != null && status.isNotEmpty) params['status'] = status;
    if (params.isNotEmpty) uri = uri.replace(queryParameters: params);

    final response = await _client.get(uri);
    if (response.statusCode == 200) {
      final data = jsonDecode(response.body) as Map<String, dynamic>;
      final list = data['credentials'] as List<dynamic>? ?? [];
      return list.map((e) => CredentialRecord.fromJson(e as Map<String, dynamic>)).toList();
    } else {
      throw Exception('Failed to get credentials: ${response.statusCode}');
    }
  }

  Future<CredentialRecord> getCredential(String said) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/credentials/$said'));
    if (response.statusCode == 200) {
      return CredentialRecord.fromJson(jsonDecode(response.body) as Map<String, dynamic>);
    } else {
      throw Exception('Credential not found: $said');
    }
  }

  Future<Map<String, dynamic>> receiveCredential({
    required String acdcJson,
    String rawJson = '',
    String format = 'acdc',
  }) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/credentials/receive'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'acdc_json': acdcJson, 'raw_json': rawJson, 'format': format}),
    );
    if (response.statusCode == 201) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      throw Exception(body['error'] ?? 'Failed to receive credential: ${response.statusCode}');
    }
  }

  /// Why the core refused to delete, accept or reject a credential, in the
  /// words it wrote for the person: that it was issued here, is withdrawn, or
  /// is not waiting (409), or is not kept (404).
  static String _credentialRefusal(http.Response response, String otherwise) =>
      _refusalWords(response, '$otherwise: ${response.statusCode}',
          alsoSaid: const {404, 409});

  Future<void> deleteCredential(String said) async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/credentials/$said'));
    if (response.statusCode != 204) {
      throw Exception(
          _credentialRefusal(response, 'Failed to delete credential'));
    }
  }

  Future<void> acceptCredential(String said) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/credentials/$said/accept'),
      headers: {'Content-Type': 'application/json'},
    );
    if (response.statusCode != 200) {
      throw Exception(
          _credentialRefusal(response, 'Failed to accept credential'));
    }
  }

  Future<void> rejectCredential(String said) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/credentials/$said/reject'),
      headers: {'Content-Type': 'application/json'},
    );
    if (response.statusCode != 204) {
      throw Exception(
          _credentialRefusal(response, 'Failed to reject credential'));
    }
  }

  /// Fetches a credential from a public delivery URL (e.g. {agent_url}/public/credential/{said}).
  /// Used in the receive-via-link flow.
  Future<Map<String, dynamic>> fetchPublicCredential(String url) async {
    final response = await _client.get(Uri.parse(url));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    } else {
      throw Exception('Failed to fetch credential from link: ${response.statusCode}');
    }
  }

  // ── Service Providers ────────────────────────────────────────────────────

  Future<ServiceProvidersListResponse> getServiceProviders({String? category, String? status}) async {
    var url = '$baseUrl/api/service-providers';
    final params = <String>[];
    if (category != null) params.add('category=$category');
    if (status != null) params.add('status=$status');
    if (params.isNotEmpty) url += '?${params.join('&')}';

    final response = await _client.get(Uri.parse(url));
    if (response.statusCode == 200) {
      return ServiceProvidersListResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to list service providers: ${response.statusCode}');
  }

  Future<ServiceProviderResponse> connectServiceProvider(String id) async {
    final response = await _client.post(Uri.parse('$baseUrl/api/service-providers/$id/connect'));
    if (response.statusCode == 200) {
      return ServiceProviderResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to connect: ${response.statusCode}');
  }

  Future<ServiceProviderResponse> disconnectServiceProvider(String id) async {
    final response = await _client.post(Uri.parse('$baseUrl/api/service-providers/$id/disconnect'));
    if (response.statusCode == 200) {
      return ServiceProviderResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to disconnect: ${response.statusCode}');
  }

  Future<ServiceProviderResponse> checkServiceProviderHealth(String id) async {
    final response = await _client.post(Uri.parse('$baseUrl/api/service-providers/$id/health'));
    if (response.statusCode == 200) {
      return ServiceProviderResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to check health: ${response.statusCode}');
  }

  // ── Assets (credential-gated access) ─────────────────────────────────────
  //
  // An "asset" is a website/domain or application the controller owns and gates
  // sign-in to. The EnrollmentPolicy on each asset is the credential gate: set
  // `requiredCredSchema` (+ optionally `requiredCredIssuer`) so a login is only
  // authorized when the assertion presents a valid ACDC of that schema issued by
  // that AID — e.g. gate a website behind an employee credential the org issued.

  Future<AssetsListResponse> listAssets() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/assets'));
    if (response.statusCode == 200) {
      return AssetsListResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to list assets: ${response.statusCode}');
  }

  Future<AssetDetailResponse> createAsset({
    required String displayName,
    required String origin,
    required String assetType, // "domain" | "application"
    String? delegationModel, // "delegated" | "standalone"
    EnrollmentPolicy? policy,
  }) async {
    final body = <String, dynamic>{
      'display_name': displayName,
      'origin': origin,
      'asset_type': assetType,
      if (delegationModel != null) 'delegation_model': delegationModel,
      'policy': (policy ?? const EnrollmentPolicy()).toJson(),
    };
    final response = await _client.post(
      Uri.parse('$baseUrl/api/assets'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (response.statusCode == 201) {
      return AssetDetailResponse.fromJson(jsonDecode(response.body));
    }
    final err = jsonDecode(response.body);
    throw Exception(err['error'] ?? 'Failed to create asset: ${response.statusCode}');
  }

  Future<AssetDetailResponse> getAsset(String id) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}'));
    if (response.statusCode == 200) {
      return AssetDetailResponse.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to get asset: ${response.statusCode}');
  }

  /// Updates the enrollment policy — this is the credential gate. To gate a
  /// website login on an employee credential, set the policy's
  /// [EnrollmentPolicy.requiredCredSchema] (schema SAID) and, to require the
  /// org's own issuance, [EnrollmentPolicy.requiredCredIssuer] (the org AID).
  Future<AssetResponse> updateAssetPolicy(String id, EnrollmentPolicy policy) async {
    final response = await _client.put(
      Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/policy'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(policy.toJson()),
    );
    if (response.statusCode == 200) {
      return AssetResponse.fromJson(jsonDecode(response.body));
    }
    final err = jsonDecode(response.body);
    throw Exception(err['error'] ?? 'Failed to update policy: ${response.statusCode}');
  }

  // Invites ─────────────────────────────────────────────────────────────────

  Future<List<AssetInvite>> listAssetInvites(String id) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/invites'));
    if (response.statusCode == 200) {
      final list = jsonDecode(response.body) as List<dynamic>? ?? [];
      return list.map((e) => AssetInvite.fromJson(e as Map<String, dynamic>)).toList();
    }
    throw Exception('Failed to list invites: ${response.statusCode}');
  }

  Future<AssetInvite> createAssetInvite(String id, {String? label, int maxUses = 0}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/invites'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({if (label != null) 'label': label, 'max_uses': maxUses}),
    );
    if (response.statusCode == 201) {
      return AssetInvite.fromJson(jsonDecode(response.body));
    }
    throw Exception('Failed to create invite: ${response.statusCode}');
  }

  Future<void> revokeAssetInvite(String id, String inviteId) async {
    final response = await _client.delete(
      Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/invites/${Uri.encodeComponent(inviteId)}'),
    );
    if (response.statusCode != 200) {
      throw Exception('Failed to revoke invite: ${response.statusCode}');
    }
  }

  // Employees (org roster + add_employee t=3) ─────────────────────────────────

  /// Mint an employee invite for [assetId] (the portal it grants access to) and
  /// its signed t=3 Ask. Returns {invite, token, url} — share `url` as a QR/link.
  /// [maxUses] 1 = invite one; 0 = invite many.
  Future<Map<String, dynamic>> createEmployeeInvite({
    required String role,
    required String assetId,
    String? label,
    int maxUses = 0,
  }) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/employees/invites'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'role': role,
        'asset_id': assetId,
        if (label != null) 'label': label,
        'max_uses': maxUses,
      }),
    );
    if (response.statusCode == 200 || response.statusCode == 201) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    throw Exception('Failed to create employee invite: ${response.statusCode}');
  }

  /// Mint the organisation-founding invite (t=4) and its signed Ask. Returns
  /// {invite, token, url} — the organisation shows `url` as the QR code or
  /// link. The organisation AID must already exist (create keys first). The
  /// signing individual scans it, signs a vouch, and becomes the
  /// organisation's active super-admin.
  Future<Map<String, dynamic>> createSignerInvite() async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/signer/invites'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({}),
    );
    if (response.statusCode == 200 || response.statusCode == 201) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    throw Exception('Failed to create signer invite: ${response.statusCode}');
  }

  /// Who this identity answers to, read from its own key event log rather than
  /// from any record beside it — so it is the same answer anybody outside the
  /// machine would get.
  Future<IdentityOwners> getOwners() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/owners/'));
    if (response.statusCode == 200) {
      return IdentityOwners.fromJson(jsonDecode(response.body) as Map<String, dynamic>);
    }
    throw Exception('Failed to read owners: ${response.statusCode}');
  }

  /// The ceremony in progress, or null. Poll this while codes are on screen:
  /// each acceptance lands here, and the last one applies the rotation.
  Future<OwnerCeremony?> getOwnerCeremony() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/owners/ceremony'));
    if (response.statusCode != 200) {
      throw Exception('Failed to read the ceremony: ${response.statusCode}');
    }
    final body = jsonDecode(response.body) as Map<String, dynamic>;
    final ceremony = body['ceremony'];
    if (ceremony == null) return null;
    return OwnerCeremony.fromJson(ceremony as Map<String, dynamic>);
  }

  /// Begin bringing owners in. Returns one invite per person, each with the URL
  /// that becomes their QR code.
  ///
  /// Nothing changes until every one of them has scanned. threshold omitted
  /// means all of them must sign afterwards.
  ///
  /// [handOver] asks for a ceremony that lists no machine key. It is refused
  /// for now (409, code `a_hand_over_cannot_start_yet`): after a hand-over
  /// the owners' devices could neither sign for the organisation nor name a
  /// new machine key, so the organisation could change nothing more through
  /// them.
  ///
  /// [remove] is owners named now whom the rotation no longer names.
  ///
  /// [newMachineKey] is the machine's routine change of key: the rotation
  /// lists this machine's key at its next generation, and the owners sign it.
  /// An organisation whose owners name its keys never rotates by the machine
  /// alone, so this is how its machine's key changes. Asked with nothing else
  /// (`startOwnerCeremony(const [], newMachineKey: true)`), it changes no owner
  /// and keeps the threshold in force. Each owner's device is given the
  /// machine's attestation of the new key with the terms, and signs only with
  /// it.
  Future<OwnerCeremony> startOwnerCeremony(List<String> invite,
      {int? threshold,
      bool handOver = false,
      List<String> remove = const [],
      bool newMachineKey = false}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/owners/ceremony'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'invite': invite,
        if (threshold != null) 'threshold': threshold,
        if (handOver) 'hand_over': true,
        if (remove.isNotEmpty) 'remove': remove,
        if (newMachineKey) 'new_machine_key': true,
      }),
    );
    if (response.statusCode == 200 || response.statusCode == 201) {
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      return OwnerCeremony.fromJson(body['ceremony'] as Map<String, dynamic>);
    }
    throw Exception(_readError(response.body) ?? 'Failed to start the ceremony: ${response.statusCode}');
  }

  /// Abandon a ceremony that is not going to finish. Kept on record rather than
  /// deleted, so somebody who already accepted can be shown what happened.
  Future<void> abandonOwnerCeremony() async {
    final response = await _client.delete(Uri.parse('$baseUrl/api/owners/ceremony'));
    if (response.statusCode != 200) {
      throw Exception('Failed to abandon the ceremony: ${response.statusCode}');
    }
  }

  String? _readError(String body) {
    try {
      final decoded = jsonDecode(body);
      if (decoded is Map<String, dynamic>) {
        final detail = decoded['details'] ?? decoded['detail'];
        final error = decoded['error'];
        if (detail != null) return '$error — $detail';
        if (error != null) return '$error';
      }
    } catch (_) {}
    return null;
  }

  /// The org roster. Each entry: {pairwise_aid, name, role, status, ...}.
  Future<List<Map<String, dynamic>>> listEmployees() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/employees/'));
    if (response.statusCode == 200) {
      final list = jsonDecode(response.body) as List<dynamic>? ?? [];
      return list.map((e) => e as Map<String, dynamic>).toList();
    }
    throw Exception('Failed to list employees: ${response.statusCode}');
  }

  Future<List<Map<String, dynamic>>> listEmployeeInvites() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/employees/invites'));
    if (response.statusCode == 200) {
      final list = jsonDecode(response.body) as List<dynamic>? ?? [];
      return list.map((e) => e as Map<String, dynamic>).toList();
    }
    throw Exception('Failed to list employee invites: ${response.statusCode}');
  }

  Future<void> revokeEmployeeInvite(String inviteId) async {
    final response = await _client.delete(
      Uri.parse('$baseUrl/api/employees/invites/${Uri.encodeComponent(inviteId)}'),
    );
    if (response.statusCode != 200) {
      throw Exception('Failed to revoke employee invite: ${response.statusCode}');
    }
  }

  /// Approve a pending employee (pending → active). They can now pass the
  /// membership gate on assets sourced to the employee list.
  Future<Map<String, dynamic>> approveEmployee(String pairwiseAid) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/employees/${Uri.encodeComponent(pairwiseAid)}/approve'),
    );
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    throw Exception('Failed to approve employee: ${response.statusCode}');
  }

  /// Revoke an employee (→ revoked). They immediately fail the membership gate.
  Future<Map<String, dynamic>> revokeEmployee(String pairwiseAid) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/employees/${Uri.encodeComponent(pairwiseAid)}/revoke'),
    );
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    throw Exception('Failed to revoke employee: ${response.statusCode}');
  }

  // Access requests ───────────────────────────────────────────────────────────

  Future<List<AssetAccessRequest>> listAssetRequests(String id) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/requests'));
    if (response.statusCode == 200) {
      final list = jsonDecode(response.body) as List<dynamic>? ?? [];
      return list.map((e) => AssetAccessRequest.fromJson(e as Map<String, dynamic>)).toList();
    }
    throw Exception('Failed to list requests: ${response.statusCode}');
  }

  Future<void> approveAssetRequest(String id, String reqId) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/requests/${Uri.encodeComponent(reqId)}/approve'),
    );
    if (response.statusCode != 200) {
      throw Exception('Failed to approve request: ${response.statusCode}');
    }
  }

  Future<void> denyAssetRequest(String id, String reqId) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/requests/${Uri.encodeComponent(reqId)}/deny'),
    );
    if (response.statusCode != 200) {
      throw Exception('Failed to deny request: ${response.statusCode}');
    }
  }

  // Members ───────────────────────────────────────────────────────────────────

  Future<List<AssetMember>> listAssetMembers(String id) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/members'));
    if (response.statusCode == 200) {
      final list = jsonDecode(response.body) as List<dynamic>? ?? [];
      return list.map((e) => AssetMember.fromJson(e as Map<String, dynamic>)).toList();
    }
    throw Exception('Failed to list members: ${response.statusCode}');
  }

  Future<void> removeAssetMember(String id, String aid) async {
    final response = await _client.delete(
      Uri.parse('$baseUrl/api/assets/${Uri.encodeComponent(id)}/members/${Uri.encodeComponent(aid)}'),
    );
    if (response.statusCode != 200) {
      throw Exception('Failed to remove member: ${response.statusCode}');
    }
  }

  // ── Contacts (read-one) ──────────────────────────────────────────────────

  Future<ContactResponse> getContact(String aid) async {
    final response = await _client.get(Uri.parse('$baseUrl/api/contacts/${Uri.encodeComponent(aid)}'));
    if (response.statusCode == 200) {
      return ContactResponse.fromJson(jsonDecode(response.body));
    }
    final err = jsonDecode(response.body);
    throw Exception(err['error'] ?? 'Failed to get contact: ${response.statusCode}');
  }

  // ── Credentials (present) ────────────────────────────────────────────────

  /// Creates an ACDC presentation of a held credential for a verifier.
  /// Returns {presentation_said, presentation_json_b64, pres_said_b64, status}.
  /// (Desktop-only — requires the Python KERI driver.)
  Future<Map<String, dynamic>> presentCredential({
    required String acdcSaid,
    required String holderAid,
    String? issuerAid,
    String? schemaSaid,
    String? cesrSignature,
  }) async {
    final body = <String, dynamic>{
      'acdc_said': acdcSaid,
      'holder_aid': holderAid,
      if (issuerAid != null) 'issuer_aid': issuerAid,
      if (schemaSaid != null) 'schema_said': schemaSaid,
      if (cesrSignature != null) 'cesr_signature': cesrSignature,
    };
    final response = await _client.post(
      Uri.parse('$baseUrl/api/credential/present'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(body),
    );
    if (response.statusCode == 201) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    final err = jsonDecode(response.body) as Map<String, dynamic>;
    throw Exception(err['error'] ?? 'Credential presentation failed: ${response.statusCode}');
  }

  // ── Universal scan (the one-click transaction initiator) ─────────────────
  //
  // The scanner is a dumb router: it forwards the scanned/pasted Ask pointer
  // (.../i/{token}) to the backend, which fetches the Ask, reads its action `t`,
  // and dispatches to the registered handler. `decode` returns a generic
  // preview; `execute` completes (or declines) the transaction. This covers ANY
  // Ask action — login, add-contact, present/receive-credential, … — through the
  // same two calls; no per-type client logic.

  /// What waits for this person's answer, from every organisation they own.
  /// Each request opens through [scanDecode] with its address.
  Future<WaitingRequests> waitingRequests() async {
    final response =
        await _client.get(Uri.parse('$baseUrl/api/waiting-requests'));
    if (response.statusCode != 200) {
      throw Exception('What waits for you could not be read: '
          '${response.statusCode}');
    }
    return WaitingRequests.fromJson(
        jsonDecode(response.body) as Map<String, dynamic>);
  }

  /// Decodes a scanned/pasted Ask pointer into a generic consent preview.
  /// The backend resolves the action type from the fetched Ask.
  Future<ScanDecodeResult> scanDecode(String url) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/scan/decode'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'url': url}),
    );
    if (response.statusCode == 200) {
      return ScanDecodeResult.fromJson(
          jsonDecode(response.body) as Map<String, dynamic>);
    }
    // The scan handlers return plain-text errors (http.Error), not JSON.
    final detail = response.body.trim();
    throw Exception(detail.isNotEmpty
        ? detail
        : 'Scan decode failed: ${response.statusCode}');
  }

  /// Completes (or declines) the decoded transaction. [tier] is the chosen
  /// escalation tier for actions that take one (e.g. add-contact).
  Future<Map<String, dynamic>> scanExecute({
    required String url,
    required bool approved,
    String? tier,
    // The ask_digest from the decode response the user approved. The core
    // refuses to execute without it, so consent is bound to the exact
    // request that was shown.
    required String askDigest,
  }) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/scan/execute'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'url': url,
        'approved': approved,
        'ask_digest': askDigest,
        if (tier != null) 'tier': tier,
      }),
    );
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    final notAuthenticated =
        PersonNotAuthenticated.of(response.statusCode, response.body);
    if (notAuthenticated != null) throw notAuthenticated;
    final detail = response.body.trim();
    throw Exception(detail.isNotEmpty
        ? detail
        : 'Scan execute failed: ${response.statusCode}');
  }

  // ── Bringing an organisation into being on rented hardware ───────────────
  //
  // A freshly provisioned instance belongs to nobody. It has generated no
  // identity and named no owner, and the two routes used here are the only
  // ones reachable in that state — deliberately, because it is the only moment
  // they are for.
  //
  // The founder's device does the naming. It mints an identifier for this
  // relationship specifically, hands over only the public half, and the
  // instance writes that identifier into the event that creates the
  // organisation. Ownership is therefore part of the key log from the first
  // moment: append-only, public, and verifiable by anyone, rather than a row in
  // a table on hardware somebody else runs.
  //
  // NO KEY REACHES THE INSTANCE. It generates its own; the founder keeps
  // theirs. That is what makes renting hardware survivable — the operator ends
  // up holding an agent that can act for itself and cannot act as its owner.

  /// Brings an organisation into being on this instance, owned by [ownerAid].
  ///
  /// Call this on a CoreService pointed at the INSTANCE, not at your own agent.
  ///
  /// [adoptionCode] is the one-time code the instance published when it was
  /// provisioned. Without it, whoever reaches an unclaimed instance first takes
  /// it.
  ///
  /// Returns the organisation's new identifier.
  /// Tells THIS agent to go and adopt another one.
  ///
  /// The owner's side of claiming. This agent already holds the root key, so it
  /// runs the ceremony itself: it asks the other agent for the key it generated
  /// for itself, issues a delegation over that key, anchors it in its own log,
  /// and hands the result back. The root key never leaves this device, and the
  /// other agent never sees it.
  ///
  /// [adoptionCode] is the one-time code issued when that agent was set up. It
  /// is what proves the agent was set up for this person rather than found by
  /// them, so it is required rather than optional — an adoption without one is
  /// a stranger claiming a machine.
  ///
  /// Owner-only, and signed as such. A browser cannot do this and should not be
  /// asked to: it holds no key, and the whole point is that the claim is made
  /// by something that does.
  /// Offers THIS computer for pairing, and returns the code to show on it.
  ///
  /// Only ever call this against the agent running on this machine. It refuses
  /// anything that is not a genuinely local request — not because being local
  /// authorises the pairing (proving control of an identity does that), but
  /// because the code is a secret meant for this machine's own screen and must
  /// not be handed out over the network.
  Future<ComputerPairingOffer> offerThisComputerForPairing() async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/pairing/offer-this-computer'),
      headers: {'Content-Type': 'application/json'},
      body: '{}',
    );
    if (response.statusCode != 200) {
      throw Exception(
          'This computer could not be offered for pairing: ${response.statusCode} ${response.body}');
    }
    final json = jsonDecode(response.body) as Map<String, dynamic>;
    return ComputerPairingOffer(
      code: (json['code'] ?? '').toString(),
      validFor:
          Duration(seconds: (json['expires_in_seconds'] as num?)?.toInt() ?? 0),
      address: (json['address'] ?? '').toString(),
    );
  }

  /// What has happened to the code this computer is showing.
  ///
  /// The screen has to say WHO took the machine, not only that somebody did.
  /// Anyone who can see the screen can read the code, and the first identity to
  /// present it decides who owns the machine — so if that was not you, finding
  /// out immediately is the whole remedy.
  Future<ThisComputersPairing> thisComputersPairingState() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/pairing/this-computer'));
    if (response.statusCode != 200) {
      throw Exception('Could not read this computer\'s pairing state: ${response.statusCode}');
    }
    final json = jsonDecode(response.body) as Map<String, dynamic>;
    return ThisComputersPairing(
      code: (json['code'] ?? '').toString(),
      remaining: Duration(seconds: (json['expires_in_seconds'] as num?)?.toInt() ?? 0),
      claimedBy: (json['claimed_by'] ?? '').toString(),
      paired: json['paired'] == true,
      address: (json['address'] ?? '').toString(),
    );
  }

  /// Mints the identity a machine will answer to, before the machine exists.
  ///
  /// ORDERING IS WHY THIS IS SEPARATE. A machine is told who may claim it
  /// BEFORE it starts — that is what stops whoever reaches it first from taking
  /// it — so the identity has to exist before the machine is even asked for.
  ///
  /// It is a PAIRWISE identity, not this person's root. A machine names its
  /// owner in what it publishes, and publishing the root would hand the
  /// identifier that identifies somebody everywhere to anyone who could reach
  /// their machine. This one means nothing outside that single relationship.
  ///
  /// Only the identifier comes back. Where its key comes from stays on the
  /// device that minted it and is looked up again at adoption.
  ///
  /// [kind] is what the identity is minted to own: `individual` for a
  /// person's own machine, `organisation` for an organisation's Identity
  /// Agent. No key log carries it, so the core keeps it from this moment
  /// (ADR-087 decision 13). Left out, the core records nothing, never a guess.
  Future<String> mintMachineOwner({String? kind}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/machines/owner-identity'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({if (kind != null) 'kind': kind}),
    );
    RootSeedRefused.throwIfRefused(response);
    if (response.statusCode != 200) {
      throw Exception(
          'Could not create an identity for this machine: ${response.statusCode}');
    }
    final aid = (jsonDecode(response.body)['aid'] ?? '').toString();
    if (aid.isEmpty) {
      throw Exception('No identity came back, so the machine would answer to nobody');
    }
    return aid;
  }

  /// A machine key's short code, as the core computes it
  /// (`authorisation.KeyFingerprint`, ADR-045 Amendment 2): sixteen characters
  /// in four groups, like `M8PN-ME83-7RPK-D6FF`.
  ///
  /// Asked of the core, never computed here, so the screen that adds a machine
  /// and the screen that confirms it cannot show different codes.
  Future<String> shortCodeOfAKey(String publicKey) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/machines/key-short-code'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'public_key': publicKey}),
    );
    if (response.statusCode != 200) {
      throw Exception(
          'Could not get the short code of this key: ${response.statusCode}');
    }
    final code = (jsonDecode(response.body)['short_code'] ?? '').toString();
    if (code.isEmpty) {
      throw Exception('No short code came back, so there is nothing to compare');
    }
    return code;
  }

  /// Asks the app that issued an invite this agent redeemed what it has published
  /// for that invite, once. Returns null while it has published nothing.
  ///
  /// The agent signs the request with the key the redeem was made with and sends
  /// it to the address the invite was redeemed at; neither is the caller's to
  /// name. The caller polls, and decides what to do with what comes back.
  ///
  /// Throws [InvitingAppRefused] when it cannot be answered: a 4xx is final (the
  /// window ended, the invite is not one this agent redeemed) so a poll that can
  /// never succeed stops, and a 5xx is [InvitingAppRefused.retryable].
  Future<Map<String, dynamic>?> whatTheInvitingAppPublished(
      String inviteToken) async {
    // The code is a secret, so it goes in the body and never in a path.
    final response = await _client.post(
      Uri.parse('$baseUrl/api/redeemed-invites/published'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'invite_token': inviteToken}),
    );
    if (response.statusCode == 202) return null;
    if (response.statusCode == 200) {
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      return (body['published'] as Map?)?.cast<String, dynamic>() ??
          <String, dynamic>{};
    }
    final reason = response.body.trim();
    throw InvitingAppRefused(
        response.statusCode,
        reason.isNotEmpty
            ? reason
            : 'The inviting app could not be asked: ${response.statusCode}');
  }

  /// What this device's own Identity Agent makes of each owner an ownership
  /// ceremony brings in ([added], as `CeremonyTerms.added` gives them),
  /// before its person agrees: the name each one's binding statement carries,
  /// once its signature holds against their identity's key log, and the
  /// comparison code the person compares with the code that owner's own phone
  /// shows, over a call or in person. An owner whose statement does not hold
  /// comes back with why ([IncomingOwnerChecked.refused]) and no name: show
  /// the identifier, never the label typed when the ceremony started.
  Future<List<IncomingOwnerChecked>> checkTheOwnersBroughtIn(
      String inviteToken, List<Map<String, dynamic>> added) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/redeemed-invites/ceremony-incoming-owners'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'invite_token': inviteToken, 'added': added}),
    );
    if (response.statusCode != 200) {
      throw Exception(response.body.trim().isNotEmpty
          ? response.body.trim()
          : 'This device\u2019s Identity Agent could not check the owners brought in: ${response.statusCode}');
    }
    final j = jsonDecode(response.body) as Map<String, dynamic>;
    return [
      for (final o in (j['owners'] as List? ?? const []))
        IncomingOwnerChecked.fromJson(Map<String, dynamic>.from(o as Map))
    ];
  }

  /// Asks this device's own Identity Agent to make the signature its key owes over a
  /// rotation of an ownership ceremony it accepted. [generation] is 0 for the
  /// first rotation and 1 for the second of a hand-over. The Identity Agent signs only a
  /// rotation of the organisation that invited it that reveals that key.
  ///
  /// [machineOffer] is the machine's attestation of the new machine key the
  /// rotation names, as the ceremony's terms give it
  /// (`CeremonyTerms.machineOffer`): required whenever the terms carry one,
  /// because the Identity Agent signs a new machine key, routine or a
  /// replacement, only with it.
  ///
  /// [restoreOpening] is the approving owner's opening where a restore
  /// opened the ceremony (`CeremonyTerms.restoreOpening`): required whenever
  /// the terms carry one, since the device then signs the new machine key
  /// only as the opening names it.
  ///
  /// [machineProposal] is the machine in force's signed proposal of its next
  /// key (`CeremonyTerms.machineProposal`), and [replacement] the replacement
  /// as the terms give it, the owner's signed request included
  /// (`CeremonyReplacement.asGiven`): each required whenever the terms carry
  /// it. The Identity Agent signs a new machine key only where the machine in
  /// force, an approving owner's opening, or an owner's request for a
  /// replacement proposed it, and refuses otherwise with
  /// `machine_key_not_proposed`.
  ///
  /// [added] is every owner the rotation brings in, as the person agreed to
  /// it, each with the proof the terms gave that the keys listed for them are
  /// their own identity's and the comparison code the person confirmed
  /// (`CeremonyTerms.added`). The Identity Agent checks each proof and code
  /// and signs a rotation that brings in exactly these.
  ///
  /// [revealed] is every other owner named now who takes part, each with the
  /// statement the terms gave that they signed with the key they reveal
  /// (`CeremonyTerms.revealed`). The Identity Agent signs no rotation that
  /// reveals an owner's key with a key or pair other than the ones that
  /// owner bound, or with no statement from them.
  ///
  /// [abandonEarlier] is the person's confirmation that a rotation this
  /// device signed earlier from the same establishment event was never
  /// finished and is abandoned. The Identity Agent honours it only once that
  /// rotation is past its bound and the organisation's witnesses hold no
  /// rotation after the event.
  ///
  /// A refusal is thrown as [CeremonyNotSigned] in the Identity Agent's own
  /// words, with its refusal code: one the person may answer by abandoning
  /// the earlier rotation says so ([CeremonyNotSigned.mayAbandonTheEarlier]).
  Future<DeviceSignature> signACeremonyRotation(String inviteToken,
      {required List<int> raw,
      required int threshold,
      required List<String> removed,
      List<Map<String, dynamic>> added = const [],
      List<Map<String, dynamic>> revealed = const [],
      Map<String, dynamic>? machineOffer,
      Map<String, dynamic>? restoreOpening,
      String machineProposal = '',
      Map<String, dynamic>? replacement,
      bool abandonEarlier = false}) async {
    final response = await _client.post(
      Uri.parse('$baseUrl/api/redeemed-invites/ceremony-signature'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'invite_token': inviteToken,
        'raw_b64': base64Encode(raw),
        // What the person agreed to: this Identity Agent refuses a rotation
        // whose thresholds or owners are not that (rule 6).
        'threshold': threshold,
        'removed': removed,
        'added': added,
        'revealed': revealed,
        if (machineOffer != null) 'machine_offer': machineOffer,
        if (restoreOpening != null) 'restore_opening': restoreOpening,
        if (machineProposal.isNotEmpty) 'machine_proposal': machineProposal,
        if (replacement != null) 'replacement': replacement,
        if (abandonEarlier) 'abandon_earlier': true,
      }),
    );
    if (response.statusCode != 200) {
      throw CeremonyNotSigned(
          response.body.trim().isNotEmpty
              ? response.body.trim()
              : 'This device\u2019s Identity Agent would not sign: ${response.statusCode}',
          refusalCode: response.headers['refusal-code'] ?? '');
    }
    final j = jsonDecode(response.body) as Map<String, dynamic>;
    return DeviceSignature(base64Decode(j['signature_b64'] as String),
        index: (j['index'] as num).toInt(),
        ondex: (j['ondex'] as num? ?? 0).toInt(),
        currentOnly: j['current_only'] == true);
  }

  Future<Map<String, dynamic>> adoptAgent({
    required Uri boxUrl,
    required String adoptionCode,
    /// The identity minted before the machine was asked for. The provisioning
    /// host was told this one may claim it, so adoption must name the same one
    /// or the machine refuses its own owner.
    String? ownerAid,

    /// What you now own: a computer of your own, or an organisation.
    ///
    /// The ceremony does not differ and the machine is never told. What differs
    /// is only what was asked — "be my always-on computer" against "be a signer
    /// and owner of this organisation" — so this is a label on your side, kept
    /// because your computers and your organisations are different lists.
    ///
    /// This is why there is no separate call for founding an organisation.
    /// There was one, and it talked to the machine directly without proving who
    /// was asking, so every organisation founded that way is now refused.
    String kind = 'individual',

    /// The software this owner is willing to adopt, as hex launch measurements.
    ///
    /// An agent with no measurement policy refuses every sealed machine, by
    /// design: read as "accept anything", a missing policy would make every
    /// other check decorative. So something has to say which software is
    /// acceptable. The published list of accepted software is that policy
    /// (the app hands it to the core at start, and the core decides); this
    /// field is the owner adding to it for this one adoption, such as an image
    /// they built themselves — the owner stating their own policy on an
    /// owner-only route.
    ///
    /// It does not make a measurement trustworthy. It records which value the
    /// owner decided to accept. Where that value came from — a published list,
    /// a build they ran themselves — is the question this cannot answer and
    /// should not appear to.
    List<String> acceptedMeasurements = const [],

    /// Where the publisher's bundle comes from; a seam for tests.
    List<MeasurementBundleSource>? measurementSources,

    /// The person's explicit choice to found a machine that names no
    /// witnesses: it can be anchored and never confirmed. Left false, such a
    /// founding is refused.
    bool acceptNeverConfirmed = false,
  }) async {
    // The core uses a list for an hour after its witnesses were asked, so hand
    // it one again before every adoption (ADR-078). Never throws, and a refusal
    // is left for the core to explain when it refuses the box.
    await refreshMeasurementList(this, sources: measurementSources);
    final response = await _client.post(
      Uri.parse('$baseUrl/api/pairing/adopt'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'box_url': boxUrl.toString(),
        'adoption_code': adoptionCode,
        if (ownerAid != null && ownerAid.isNotEmpty) 'owner_aid': ownerAid,
        'kind': kind,
        if (acceptedMeasurements.isNotEmpty)
          'accepted_measurements': acceptedMeasurements,
        if (acceptNeverConfirmed) 'accept_never_confirmed': true,
      }),
    );
    return _theFoundingAttempt(response, 'Adoption failed');
  }

  /// Every founding this device has begun, the newest first, each with its
  /// state: founded, refused, expired, abandoned, or a state it is resumed
  /// from. A founding is kept by the core before anything is sent to the
  /// machine, so one interrupted by a restart is listed here.
  Future<List<Map<String, dynamic>>> foundingAttempts() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/pairing/attempts'));
    if (response.statusCode != 200) {
      throw Exception('Could not list the foundings: ${response.statusCode}');
    }
    final body = jsonDecode(response.body) as Map<String, dynamic>;
    return [
      for (final a in (body['attempts'] as List? ?? const []))
        Map<String, dynamic>.from(a as Map),
    ];
  }

  /// Resumes a founding from where it stopped. A founding whose machine did
  /// not answer is asked about again, never treated as failed.
  Future<Map<String, dynamic>> resumeFoundingAttempt(String attemptId) async {
    final response = await _client.post(Uri.parse(
        '$baseUrl/api/pairing/attempts/${Uri.encodeComponent(attemptId)}/resume'));
    return _theFoundingAttempt(response, 'The founding could not be resumed');
  }

  /// Gives a founding up at the person's word. Where the owner identity has
  /// already anchored the machine, the core gives that identity up for good,
  /// and the next founding names a fresh one.
  Future<Map<String, dynamic>> abandonFoundingAttempt(String attemptId) async {
    final response = await _client.post(Uri.parse(
        '$baseUrl/api/pairing/attempts/${Uri.encodeComponent(attemptId)}/abandon'));
    if (response.statusCode == 200) {
      return jsonDecode(response.body) as Map<String, dynamic>;
    }
    _throwTheRefusal(response, 'The founding could not be given up');
  }

  /// A founding's answer: the attempt, with its state and reason, whatever
  /// the status (founded, waiting, refused, expired, abandoned), so a screen
  /// switches on [FoundingAttempt.state] and [FoundingAttempt.reason]. Only an
  /// answer that carries no attempt is thrown.
  Map<String, dynamic> _theFoundingAttempt(http.Response response, String what) {
    try {
      final body = jsonDecode(response.body);
      if (body is Map<String, dynamic> && body.containsKey('state') && body.containsKey('attempt_id')) {
        return body;
      }
    } on FormatException {
      // Not an attempt; said below.
    }
    _throwTheRefusal(response, what);
  }

  Never _throwTheRefusal(http.Response response, String what) {
    RootSeedRefused.throwIfRefused(response);
    // The core's refusals are already written for a person; this only strips
    // the JSON wrapper so a screen does not have to.
    try {
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      final detail =
          (body['error'] is String && body['state'] == 'refused' ? body['error'] : null) ??
              body['details'] ?? body['detail'] ?? body['error'] ?? '';
      throw Exception(detail.toString().isNotEmpty ? detail.toString() : '$what (${response.statusCode})');
    } on FormatException {
      throw Exception('$what (${response.statusCode})');
    }
  }

  /// Who agreed to own this agent, as sealed when they agreed.
  ///
  /// Not the same question as [getOwners], and the difference decides which one
  /// a screen wants. That reads the owners out of an identity's own key event
  /// log — the answer anybody outside can check — and needs an identity to
  /// exist. This is what was sealed in at the moment somebody agreed, which is
  /// the only answer available BEFORE the identity is founded.
  ///
  /// Returns null when nobody has claimed this agent, which is an ordinary
  /// state rather than a failure.
  Future<({String aid, String publicKey})?> sealedOwner() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/owners/authority'));
    if (response.statusCode != 200) {
      throw Exception('Could not read who owns this agent: ${response.statusCode}');
    }
    final owner = (jsonDecode(response.body) as Map<String, dynamic>)['owner'];
    if (owner is! Map) return null;
    final aid = (owner['aid'] ?? '').toString();
    final key = (owner['public_key'] ?? '').toString();
    if (aid.isEmpty || key.isEmpty) return null;
    return (aid: aid, publicKey: key);
  }

  /// The keys this agent seals its backups to — the owner's, recorded when
  /// they agreed to own it.
  ///
  /// Public halves. They are read back rather than re-derived because the seed
  /// they come from is on the OWNER's device and never on this one, so this is
  /// the only copy an organisation has.
  Future<List<String>> recoveryKeysHeld() async {
    final response = await _client.get(Uri.parse('$baseUrl/api/backup/config'));
    if (response.statusCode != 200) return const [];
    final cfg = jsonDecode(response.body) as Map<String, dynamic>;
    final keys = cfg['seal_to_public_keys_b64'];
    if (keys is! List) return const [];
    return keys.map((k) => k.toString()).where((k) => k.isNotEmpty).toList();
  }


  // ── What the watcher found (the core's /api/watcher/*) ──────────────────────

  Future<Map<String, dynamic>> _watcherJson(http.Response r, String what) {
    if (r.statusCode == 200) {
      return Future.value(jsonDecode(r.body) as Map<String, dynamic>);
    }
    if (r.statusCode == 404 && _code(r.body) == 'watcher_off') {
      throw const WatcherNotRunning();
    }
    throw Exception('$what failed: ${r.statusCode}');
  }

  /// The machine-readable `code` of an error answer, so a screen never tells
  /// "watcher off" from "never checked" by the wording of the message.
  static String? _code(String body) {
    try {
      return (jsonDecode(body) as Map)['code'] as String?;
    } catch (_) {
      return null;
    }
  }

  /// Is the watcher on, and whom does it believe. An agent with no watcher
  /// answers "off" rather than failing, so a screen can say so.
  Future<WatcherStatus> getWatcherStatus() async {
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/status'));
    return WatcherStatus.fromJson(await _watcherJson(r, 'Watcher status'));
  }

  /// Duplicity alerts, newest first. [onlyOpen] leaves out resolved ones. Throws
  /// when the watcher is off, so "off" is never read as "no alerts".
  Future<List<WatcherAlert>> getWatcherAlerts({String? aid, bool onlyOpen = false}) async {
    final q = <String, String>{if (aid != null) 'aid': aid, if (onlyOpen) 'open': 'true'};
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/alerts').replace(queryParameters: q.isEmpty ? null : q));
    final body = await _watcherJson(r, 'Watcher alerts');
    return ((body['alerts'] ?? const []) as List)
        .map((e) => WatcherAlert.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  /// The identities with an open alert, for a contact list's Blocked filter.
  /// When the watcher is off there are none to show, and the list simply has
  /// no Blocked entries; the Watchers screen is where "off" is said. Any other
  /// failure is thrown: a safety signal that vanishes quietly is worse than an
  /// error.
  Future<Set<String>> getAidsWithOpenAlerts() async {
    try {
      return aidsWithOpenAlerts(await getWatcherAlerts(onlyOpen: true));
    } on WatcherNotRunning {
      return <String>{};
    }
  }

  /// Records that the owner has seen an alert. It stays an alert.
  Future<void> acknowledgeWatcherAlert(int id) async {
    final r = await _client.post(Uri.parse('$baseUrl/api/watcher/alerts/$id/acknowledge'));
    await _watcherJson(r, 'Acknowledge alert');
  }

  /// Closes an alert; [note] says why and is required.
  Future<void> resolveWatcherAlert(int id, {required String note}) async {
    final r = await _client.post(
      Uri.parse('$baseUrl/api/watcher/alerts/$id/resolve'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'note': note}),
    );
    await _watcherJson(r, 'Resolve alert');
  }

  /// The newest check of every identity checked, by aid.
  Future<Map<String, ContactWatchCheck>> getWatcherChecks() async {
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/checks'));
    final body = await _watcherJson(r, 'Watcher checks');
    return {
      for (final e in (body['checks'] ?? const []) as List)
        (e['aid'] ?? '').toString(): ContactWatchCheck.fromJson(e as Map<String, dynamic>),
    };
  }

  /// The newest check of one identity, or null when it was never checked (or
  /// the owner opted it out, which reads the same).
  Future<ContactWatchCheck?> getWatcherCheck(String aid) async {
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/checks/${Uri.encodeComponent(aid)}'));
    if (r.statusCode == 404 && _code(r.body) == 'never_checked') return null;
    return ContactWatchCheck.fromJson(await _watcherJson(r, 'Watcher check'));
  }

  /// The watchers whose answers are believed: the shipped ones, and those the owner added.
  Future<({List<String> shipped, List<String> added})> getTrustedWatchers() async {
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/trusted'));
    final b = await _watcherJson(r, 'Trusted watchers');
    List<String> l(Object? v) => ((v ?? const []) as List).map((e) => e.toString()).toList();
    return (shipped: l(b['shipped']), added: l(b['added']));
  }

  /// Replaces the watchers the owner added (the whole list, which may be empty).
  Future<void> setTrustedWatchers(List<String> aids) async {
    final r = await _client.put(
      Uri.parse('$baseUrl/api/watcher/trusted'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'aids': aids}),
    );
    await _watcherJson(r, 'Set trusted watchers');
  }

  /// The watcher addresses this identity names to contacts in its introduction.
  Future<List<String>> getWatcherHints() async {
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/hints'));
    final b = await _watcherJson(r, 'Watcher hints');
    return ((b['hints'] ?? const []) as List).map((e) => e.toString()).toList();
  }

  Future<void> setWatcherHints(List<String> urls) async {
    final r = await _client.put(
      Uri.parse('$baseUrl/api/watcher/hints'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'urls': urls}),
    );
    await _watcherJson(r, 'Set watcher hints');
  }

  /// Whether this agent's watcher is silent about [aid] to peers.
  Future<bool> getWatcherOptOut(String aid) async {
    final r = await _client.get(Uri.parse('$baseUrl/api/watcher/opt-out').replace(queryParameters: {'aid': aid}));
    final b = await _watcherJson(r, 'Watcher opt-out');
    return b['opted_out'] == true;
  }

  Future<void> setWatcherOptOut(String aid, {required bool optedOut}) async {
    final r = await _client.put(
      Uri.parse('$baseUrl/api/watcher/opt-out'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'aid': aid, 'opted_out': optedOut}),
    );
    await _watcherJson(r, 'Set watcher opt-out');
  }

  void dispose() {
    _client.close();
  }
}

// ── Guardianship models ─────────────────────────────────────────────────────

class GuardianshipResponse {
  final String id;
  final String type;
  final String dependentAid;
  final String dependentName;
  final String status;
  final String hostingType;
  final String hostingUrl;
  final String createdAt;
  final String updatedAt;
  final EmancipationTriggerResponse? emancipationTrigger;
  /// The keys in the dependent's multi-signature key set. Keys only: no
  /// identifier of a guardian is kept.
  final List<MultisigParticipantResponse> multisigParticipants;
  final int multisigThreshold;
  final Map<String, String> metadata;
  final String credentialSaid;

  GuardianshipResponse({
    required this.id,
    required this.type,
    required this.dependentAid,
    required this.dependentName,
    required this.status,
    required this.hostingType,
    required this.hostingUrl,
    required this.createdAt,
    required this.updatedAt,
    this.emancipationTrigger,
    required this.multisigParticipants,
    required this.multisigThreshold,
    required this.metadata,
    this.credentialSaid = '',
  });

  factory GuardianshipResponse.fromJson(Map<String, dynamic> json) {
    return GuardianshipResponse(
      id: json['id'] as String? ?? '',
      type: json['type'] as String? ?? '',
      dependentAid: json['dependent_aid'] as String? ?? '',
      dependentName: json['dependent_name'] as String? ?? '',
      status: json['status'] as String? ?? '',
      hostingType: json['hosting_type'] as String? ?? '',
      hostingUrl: json['hosting_url'] as String? ?? '',
      createdAt: json['created_at'] as String? ?? '',
      updatedAt: json['updated_at'] as String? ?? '',
      emancipationTrigger: json['emancipation_trigger'] != null
          ? EmancipationTriggerResponse.fromJson(json['emancipation_trigger'])
          : null,
      multisigParticipants: (json['multisig_participants'] as List<dynamic>?)
          ?.map((e) => MultisigParticipantResponse.fromJson(e as Map<String, dynamic>))
          .toList() ?? [],
      multisigThreshold: (json['multisig_threshold'] as num?)?.toInt() ?? 0,
      metadata: (json['metadata'] as Map<String, dynamic>?)
          ?.map((k, v) => MapEntry(k, v.toString())) ?? {},
      credentialSaid: json['credential_said'] as String? ?? '',
    );
  }

  String get typeLabel {
    switch (type) {
      case 'minor_child': return 'Minor Child';
      case 'elderly': return 'Elderly Family Member';
      case 'disability': return 'Person with a Disability';
      case 'temporary': return 'Temporary Guardianship';
      default: return type;
    }
  }

  bool get isActive => status == 'active';
}

/// One public key in a dependent's key set, and what it is for
/// (guardian, co_guardian, court, emergency or dependent).
class MultisigParticipantResponse {
  final String publicKey;
  final String role;

  MultisigParticipantResponse({required this.publicKey, required this.role});

  factory MultisigParticipantResponse.fromJson(Map<String, dynamic> json) {
    return MultisigParticipantResponse(
      publicKey: json['public_key'] as String? ?? '',
      role: json['role'] as String? ?? '',
    );
  }

  Map<String, dynamic> toJson() => {'public_key': publicKey, 'role': role};
}

class EmancipationTriggerResponse {
  final String type;
  final String value;

  EmancipationTriggerResponse({required this.type, required this.value});

  factory EmancipationTriggerResponse.fromJson(Map<String, dynamic> json) {
    return EmancipationTriggerResponse(
      type: json['type'] as String? ?? '',
      value: json['value'] as String? ?? '',
    );
  }

  Map<String, dynamic> toJson() => {'type': type, 'value': value};
}

class GuardianshipsListResponse {
  final List<GuardianshipResponse> guardianships;
  final int count;

  GuardianshipsListResponse({required this.guardianships, required this.count});

  factory GuardianshipsListResponse.fromJson(Map<String, dynamic> json) {
    return GuardianshipsListResponse(
      guardianships: (json['guardianships'] as List<dynamic>?)
          ?.map((e) => GuardianshipResponse.fromJson(e as Map<String, dynamic>))
          .toList() ?? [],
      count: (json['count'] as num?)?.toInt() ?? 0,
    );
  }
}

class EnclaveStatusResponse {
  final bool hardwareBacked;
  final String backingType;
  final String backingLabel;
  final bool? tpmPresent;
  final bool? tpmEnabled;
  // The real device-trust verdict computed by the backend TrustGate from the
  // attestation chain (identity-agent-core/server/enclave_detect.go →
  // trustAllowed). Null means the backend didn't evaluate trust. Onboarding
  // gates fail-closed on this: only `true` proceeds.
  final bool? trustAllowed;

  /// What this machine can protect a key with and what protects the root seed
  /// (the core's keyProtection). Null when the core did not report it.
  final KeyProtectionDto? keyProtection;

  EnclaveStatusResponse({
    required this.hardwareBacked,
    required this.backingType,
    required this.backingLabel,
    this.tpmPresent,
    this.tpmEnabled,
    this.trustAllowed,
    this.keyProtection,
  });

  factory EnclaveStatusResponse.fromJson(Map<String, dynamic> json) {
    return EnclaveStatusResponse(
      hardwareBacked: json['hardwareBacked'] as bool? ?? false,
      backingType: json['backingType'] as String? ?? 'software',
      backingLabel: json['backingLabel'] as String? ?? 'Software',
      tpmPresent: json['tpmPresent'] as bool?,
      tpmEnabled: json['tpmEnabled'] as bool?,
      trustAllowed: json['trustAllowed'] as bool?,
      keyProtection: json['keyProtection'] is Map
          ? KeyProtectionDto.fromJson(Map<String, dynamic>.from(json['keyProtection'] as Map))
          : null,
    );
  }
}

/// The core's keyProtection: what this machine can protect a key with, and
/// what protects the root seed.
class KeyProtectionDto {
  const KeyProtectionDto({
    required this.status,
    this.kind = '',
    this.rootKeyPermitted = false,
    this.seedWrapped = false,
    this.seedWrapScheme = '',
    this.rootKeyRefusal = '',
    this.seedProtection,
  });

  final String status;
  final String kind;
  final bool rootKeyPermitted;
  final bool seedWrapped;
  final String seedWrapScheme;

  /// Why a root key is refused although the hardware could hold one, in words
  /// to show a person. Empty when nothing is refused, and empty on a
  /// development build, which is not refused: it reads
  /// [SeedProtectionDto] instead for the fact that the seed is not
  /// hardware-protected.
  final String rootKeyRefusal;
  final SeedProtectionDto? seedProtection;

  factory KeyProtectionDto.fromJson(Map<String, dynamic> j) => KeyProtectionDto(
        status: j['status'] as String? ?? '',
        kind: j['kind'] as String? ?? '',
        rootKeyPermitted: j['rootKeyPermitted'] as bool? ?? false,
        seedWrapped: j['seedWrapped'] as bool? ?? false,
        seedWrapScheme: j['seedWrapScheme'] as String? ?? '',
        rootKeyRefusal: j['rootKeyRefusal'] as String? ?? '',
        seedProtection: j['seedProtection'] is Map
            ? SeedProtectionDto.fromJson(Map<String, dynamic>.from(j['seedProtection'] as Map))
            : null,
      );
}

/// What protects the root seed, stored or about to be.
class SeedProtectionDto {
  const SeedProtectionDto({
    this.stored = false,
    this.protection = '',
    this.hardwareProtected = false,
    this.notProtectedWhy = '',
    this.howItGetsProtected = '',
    this.developmentBuild = false,
  });

  final bool stored;
  final String protection;

  /// False means the seed is NOT under hardware. Never present it as protected.
  final bool hardwareProtected;
  final String notProtectedWhy;
  final String howItGetsProtected;

  /// True for a development build, the only kind that may hold a seed that is
  /// not hardware-protected. An app shows "not hardware-protected
  /// (development build)" when this is set and [hardwareProtected] is not.
  final bool developmentBuild;

  factory SeedProtectionDto.fromJson(Map<String, dynamic> j) => SeedProtectionDto(
        stored: j['stored'] as bool? ?? false,
        protection: j['protection'] as String? ?? '',
        hardwareProtected: j['hardwareProtected'] as bool? ?? false,
        notProtectedWhy: j['notProtectedWhy'] as String? ?? '',
        howItGetsProtected: j['howItGetsProtected'] as String? ?? '',
        developmentBuild: j['developmentBuild'] as bool? ?? false,
      );
}

// ShareAction represents a user-facing engagement action in the Share menu.
// Managed by the Data Manager sandbox app; persisted in identity.db.
class ShareAction {
  final String id;
  final String actionKey;
  final String name;
  final String subtitle;
  final String icon;
  final bool isEnabled;
  final int sortOrder;

  const ShareAction({
    required this.id,
    required this.actionKey,
    required this.name,
    required this.subtitle,
    required this.icon,
    required this.isEnabled,
    required this.sortOrder,
  });

  factory ShareAction.fromJson(Map<String, dynamic> json) {
    return ShareAction(
      id: json['id'] as String? ?? '',
      actionKey: json['action_key'] as String? ?? '',
      name: json['name'] as String? ?? '',
      subtitle: json['subtitle'] as String? ?? '',
      icon: json['icon'] as String? ?? '',
      isEnabled: json['is_enabled'] == true,
      sortOrder: (json['sort_order'] as num?)?.toInt() ?? 0,
    );
  }

  Map<String, dynamic> toJson() => {
    'id': id,
    'action_key': actionKey,
    'name': name,
    'subtitle': subtitle,
    'icon': icon,
    'is_enabled': isEnabled,
    'sort_order': sortOrder,
  };
}

// ── Built-in schema catalog models ────────────────────────────────────────────

class SchemaField {
  final String key;
  final String label;
  final String type; // "string" | "boolean" | "date" | "aid"
  final bool required;
  final String placeholder;

  const SchemaField({
    required this.key,
    required this.label,
    required this.type,
    required this.required,
    required this.placeholder,
  });

  factory SchemaField.fromJson(Map<String, dynamic> json) => SchemaField(
    key:         json['Key']         as String? ?? '',
    label:       json['Label']       as String? ?? '',
    type:        json['Type']        as String? ?? 'string',
    required:    json['Required']    as bool?   ?? false,
    placeholder: json['Placeholder'] as String? ?? '',
  );
}

class BuiltinSchema {
  final String said;
  final String name;
  final String description;
  final List<SchemaField> fields;

  const BuiltinSchema({
    required this.said,
    required this.name,
    required this.description,
    required this.fields,
  });

  factory BuiltinSchema.fromJson(Map<String, dynamic> json) => BuiltinSchema(
    said:        json['SAID']        as String? ?? '',
    name:        json['Name']        as String? ?? '',
    description: json['Description'] as String? ?? '',
    fields: (json['Fields'] as List<dynamic>? ?? [])
        .map((f) => SchemaField.fromJson(f as Map<String, dynamic>))
        .toList(),
  );
}

// ── Credential data model ──────────────────────────────────────────────────────

class CredentialRecord {
  final String said;
  final String issuerAid;
  final String holderAid;
  final String schemaSaid;
  final String acdcJson;
  final String ixnSaid;
  final String cesrSignature;
  final String issuedAt;
  final String status;
  final String format;
  final String credentialType;
  final String issuerName;
  final String issuerLogoUrl;
  final String expiryDate;
  final String rawJson;

  const CredentialRecord({
    required this.said,
    required this.issuerAid,
    required this.holderAid,
    required this.schemaSaid,
    required this.acdcJson,
    required this.ixnSaid,
    required this.cesrSignature,
    required this.issuedAt,
    required this.status,
    required this.format,
    required this.credentialType,
    required this.issuerName,
    required this.issuerLogoUrl,
    required this.expiryDate,
    required this.rawJson,
  });

  factory CredentialRecord.fromJson(Map<String, dynamic> json) {
    return CredentialRecord(
      said:           json['said']            as String? ?? '',
      issuerAid:      json['issuer_aid']       as String? ?? '',
      holderAid:      json['holder_aid']       as String? ?? '',
      schemaSaid:     json['schema_said']      as String? ?? '',
      acdcJson:       json['acdc_json']        as String? ?? '',
      ixnSaid:        json['ixn_said']         as String? ?? '',
      cesrSignature:  json['cesr_signature']   as String? ?? '',
      issuedAt:       json['issued_at']        as String? ?? '',
      status:         json['status']           as String? ?? '',
      format:         json['format']           as String? ?? 'acdc',
      credentialType: json['credential_type']  as String? ?? '',
      issuerName:     json['issuer_name']      as String? ?? '',
      issuerLogoUrl:  json['issuer_logo_url']  as String? ?? '',
      expiryDate:     json['expiry_date']      as String? ?? '',
      rawJson:        json['raw_json']         as String? ?? '',
    );
  }

  bool get isExpired {
    if (expiryDate.isEmpty) return false;
    try {
      return DateTime.parse(expiryDate).isBefore(DateTime.now());
    } catch (_) {
      return false;
    }
  }

  bool get expiringWithin30Days {
    if (expiryDate.isEmpty) return false;
    try {
      final exp = DateTime.parse(expiryDate);
      final now = DateTime.now();
      return !exp.isBefore(now) && exp.isBefore(now.add(const Duration(days: 30)));
    } catch (_) {
      return false;
    }
  }

  // Attempt to extract a primary claim from the ACDC JSON.
  // Returns a human-readable string representing the most prominent claim.
  /// Decode acdcJson which may be base64-encoded or raw JSON.
  String get decodedAcdcJson {
    if (acdcJson.isEmpty) return '';
    if (acdcJson.trimLeft().startsWith('{')) return acdcJson;
    try {
      return utf8.decode(base64Decode(acdcJson));
    } catch (_) {
      return acdcJson;
    }
  }

  String get primaryClaim {
    if (acdcJson.isEmpty) return said.length > 20 ? '${said.substring(0, 20)}...' : said;
    try {
      final acdc = Map<String, dynamic>.from(jsonDecode(decodedAcdcJson) as Map);
      final a = acdc['a'];
      final attrs = a is Map ? Map<String, dynamic>.from(a) : null;
      if (attrs != null) {
        for (final key in ['email', 'name', 'fullName', 'full_name', 'identifier',
                           'licenseNumber', 'license_number', 'id', 'subject']) {
          if (attrs[key] is String && (attrs[key] as String).isNotEmpty) {
            return attrs[key] as String;
          }
        }
        // Fall back to first non-empty string value
        for (final val in attrs.values) {
          if (val is String && val.isNotEmpty) return val;
        }
      }
    } catch (_) {}
    return said.length > 20 ? '${said.substring(0, 20)}...' : said;
  }
}

// ── Service Provider models ─────────────────────────────────────────────────

class ServiceProviderResponse {
  final String id;
  final String providerName;
  final String providerAid;
  final String category;
  final String displayName;
  final String endpointUrl;
  final String status;
  final String health;
  final String healthCheckedAt;
  final String companyHq;
  final String serverRegion;
  final int identityLevel;
  final int grapeScore;
  final List<String> capabilities;
  final String termsUrl;
  final String termsAcceptedAt;
  final String termsVersion;
  final String connectedAt;
  final Map<String, String> configuration;
  final bool isDefault;
  final String source;

  ServiceProviderResponse({
    required this.id,
    required this.providerName,
    required this.providerAid,
    required this.category,
    required this.displayName,
    required this.endpointUrl,
    required this.status,
    required this.health,
    required this.healthCheckedAt,
    required this.companyHq,
    required this.serverRegion,
    required this.identityLevel,
    required this.grapeScore,
    required this.capabilities,
    required this.termsUrl,
    required this.termsAcceptedAt,
    required this.termsVersion,
    required this.connectedAt,
    required this.configuration,
    required this.isDefault,
    required this.source,
  });

  factory ServiceProviderResponse.fromJson(Map<String, dynamic> json) {
    return ServiceProviderResponse(
      id: json['id'] as String? ?? '',
      providerName: json['provider_name'] as String? ?? '',
      providerAid: json['provider_aid'] as String? ?? '',
      category: json['category'] as String? ?? '',
      displayName: json['display_name'] as String? ?? '',
      endpointUrl: json['endpoint_url'] as String? ?? '',
      status: json['status'] as String? ?? '',
      health: json['health'] as String? ?? 'unknown',
      healthCheckedAt: json['health_checked_at'] as String? ?? '',
      companyHq: json['company_hq'] as String? ?? '',
      serverRegion: json['server_region'] as String? ?? '',
      identityLevel: (json['identity_level'] as num?)?.toInt() ?? 0,
      grapeScore: (json['grape_score'] as num?)?.toInt() ?? 0,
      capabilities: (json['capabilities'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
      termsUrl: json['terms_url'] as String? ?? '',
      termsAcceptedAt: json['terms_accepted_at'] as String? ?? '',
      termsVersion: json['terms_version'] as String? ?? '',
      connectedAt: json['connected_at'] as String? ?? '',
      configuration: (json['configuration'] as Map<String, dynamic>?)?.map((k, v) => MapEntry(k, v.toString())) ?? {},
      isDefault: json['is_default'] == true,
      source: json['source'] as String? ?? '',
    );
  }

  String get categoryLabel {
    switch (category) {
      case 'infrastructure': return 'Infrastructure';
      case 'witness': return 'Witness';
      case 'cloud_hsm': return 'Cloud HSM';
      case 'tunneling': return 'Tunneling';
      default: return category;
    }
  }

  bool get isConnected => status == 'connected';
  bool get isHealthy => health == 'healthy';
}

class ServiceProvidersListResponse {
  final List<ServiceProviderResponse> providers;
  final int count;

  ServiceProvidersListResponse({required this.providers, required this.count});

  factory ServiceProvidersListResponse.fromJson(Map<String, dynamic> json) {
    return ServiceProvidersListResponse(
      providers: (json['providers'] as List<dynamic>?)
          ?.map((e) => ServiceProviderResponse.fromJson(e as Map<String, dynamic>))
          .toList() ?? [],
      count: (json['count'] as num?)?.toInt() ?? 0,
    );
  }
}

// ── Asset models (credential-gated access) ───────────────────────────────────

// EnrollmentPolicy is the per-asset access gate. `mode` is enforced by OSS core;
// the credential-gating fields (`requiredCredSchema`/`requiredCredIssuer`)
// authorize a sign-in only when the assertion presents a valid, unrevoked ACDC
// of that schema (and, if set, issued by that AID). The core cannot check
// `requiredAal`, `requiredBadge` or `requiredOfaScore`: saving a policy that
// sets any of them is refused (400 naming the gate), and a sign-in to an asset
// that already carries one is refused.
class EnrollmentPolicy {
  final String mode; // "open" | "request" | "invite"
  final int requiredAal; // NIST 800-63B level 1/2/3; 0 = not required
  final String requiredBadge; // ""|"green"|"yellow"|"red"
  final int requiredOfaScore; // 0 = not required
  final String requiredCredSchema; // schema SAID; "" = no credential required
  final String requiredCredIssuer; // issuer AID; "" = any issuer
  // "" | "asset" = gate on this asset's own members; "employees" = gate on the
  // org's ACTIVE employee list (the AID method for an employee portal).
  final String membershipSource;

  const EnrollmentPolicy({
    this.mode = 'open',
    this.requiredAal = 0,
    this.requiredBadge = '',
    this.requiredOfaScore = 0,
    this.requiredCredSchema = '',
    this.requiredCredIssuer = '',
    this.membershipSource = '',
  });

  factory EnrollmentPolicy.fromJson(Map<String, dynamic> json) => EnrollmentPolicy(
    mode: json['mode'] as String? ?? 'open',
    requiredAal: (json['required_aal'] as num?)?.toInt() ?? 0,
    requiredBadge: json['required_badge'] as String? ?? '',
    requiredOfaScore: (json['required_ofa_score'] as num?)?.toInt() ?? 0,
    requiredCredSchema: json['required_cred_schema'] as String? ?? '',
    requiredCredIssuer: json['required_cred_issuer'] as String? ?? '',
    membershipSource: json['membership_source'] as String? ?? '',
  );

  Map<String, dynamic> toJson() => {
    'mode': mode,
    'required_aal': requiredAal,
    'required_badge': requiredBadge,
    'required_ofa_score': requiredOfaScore,
    'required_cred_schema': requiredCredSchema,
    'required_cred_issuer': requiredCredIssuer,
    'membership_source': membershipSource,
  };

  EnrollmentPolicy copyWith({
    String? mode,
    int? requiredAal,
    String? requiredBadge,
    int? requiredOfaScore,
    String? requiredCredSchema,
    String? requiredCredIssuer,
    String? membershipSource,
  }) => EnrollmentPolicy(
    mode: mode ?? this.mode,
    requiredAal: requiredAal ?? this.requiredAal,
    requiredBadge: requiredBadge ?? this.requiredBadge,
    requiredOfaScore: requiredOfaScore ?? this.requiredOfaScore,
    requiredCredSchema: requiredCredSchema ?? this.requiredCredSchema,
    requiredCredIssuer: requiredCredIssuer ?? this.requiredCredIssuer,
    membershipSource: membershipSource ?? this.membershipSource,
  );

  bool get gatesOnCredential => requiredCredSchema.isNotEmpty;
  bool get gatesOnEmployees => membershipSource == 'employees';
}

class AssetResponse {
  final String id;
  final String displayName;
  final String assetType; // "domain" | "application"
  final String origin;
  final String pairwiseAid;
  final String delegationModel; // "delegated" | "standalone"
  final String delegatorAid;
  final EnrollmentPolicy policy;
  final int keyScheme;
  final String createdAt;
  final String updatedAt;

  const AssetResponse({
    required this.id,
    required this.displayName,
    required this.assetType,
    required this.origin,
    required this.pairwiseAid,
    required this.delegationModel,
    this.delegatorAid = '',
    required this.policy,
    this.keyScheme = 0,
    this.createdAt = '',
    this.updatedAt = '',
  });

  /// The asset can sign login challenges with a key its Identity Agent makes
  /// from the asset's id (key scheme 1). An asset enrolled with a key held
  /// elsewhere has none here.
  bool get canSign => keyScheme == 1;

  factory AssetResponse.fromJson(Map<String, dynamic> json) => AssetResponse(
    id: json['id'] as String? ?? '',
    displayName: json['display_name'] as String? ?? '',
    assetType: json['asset_type'] as String? ?? '',
    origin: json['origin'] as String? ?? '',
    pairwiseAid: json['pairwise_aid'] as String? ?? '',
    delegationModel: json['delegation_model'] as String? ?? '',
    delegatorAid: json['delegator_aid'] as String? ?? '',
    policy: json['policy'] != null
        ? EnrollmentPolicy.fromJson(json['policy'] as Map<String, dynamic>)
        : const EnrollmentPolicy(),
    keyScheme: (json['key_scheme'] as num?)?.toInt() ?? 0,
    createdAt: json['created_at'] as String? ?? '',
    updatedAt: json['updated_at'] as String? ?? '',
  );
}

// AssetListItem wraps an asset with its aggregate counts, as returned by the
// list endpoint (`{"assets": [{asset, member_count, pending_count}]}`).
class AssetListItem {
  final AssetResponse asset;
  final int memberCount;
  final int pendingCount;

  const AssetListItem({
    required this.asset,
    this.memberCount = 0,
    this.pendingCount = 0,
  });

  factory AssetListItem.fromJson(Map<String, dynamic> json) => AssetListItem(
    asset: AssetResponse.fromJson(json['asset'] as Map<String, dynamic>),
    memberCount: (json['member_count'] as num?)?.toInt() ?? 0,
    pendingCount: (json['pending_count'] as num?)?.toInt() ?? 0,
  );
}

class AssetsListResponse {
  final List<AssetListItem> assets;

  const AssetsListResponse({required this.assets});

  factory AssetsListResponse.fromJson(Map<String, dynamic> json) => AssetsListResponse(
    assets: (json['assets'] as List<dynamic>?)
        ?.map((e) => AssetListItem.fromJson(e as Map<String, dynamic>))
        .toList() ?? [],
  );
}

// AssetDetailResponse is returned by create/get (`{asset, sdk_config}`).
// sdkConfig carries the login-SDK env for the asset's site (pairwise AID, OOBI,
// asset id, enrollment mode).
class AssetDetailResponse {
  final AssetResponse asset;
  final Map<String, String> sdkConfig;

  const AssetDetailResponse({required this.asset, this.sdkConfig = const {}});

  factory AssetDetailResponse.fromJson(Map<String, dynamic> json) => AssetDetailResponse(
    asset: AssetResponse.fromJson(json['asset'] as Map<String, dynamic>),
    sdkConfig: (json['sdk_config'] as Map<String, dynamic>?)
        ?.map((k, v) => MapEntry(k, v?.toString() ?? '')) ?? {},
  );
}

class AssetInvite {
  /// What the invite is called in lists and in revoking it. The code itself
  /// ([token]) is returned only when the invite is made.
  final String id;
  final String token;
  final String assetId;
  final String label;
  final int maxUses; // 0 = unlimited
  final int useCount;
  final String createdAt;
  final bool revoked;

  const AssetInvite({
    this.id = '',
    this.token = '',
    required this.assetId,
    this.label = '',
    this.maxUses = 0,
    this.useCount = 0,
    this.createdAt = '',
    this.revoked = false,
  });

  factory AssetInvite.fromJson(Map<String, dynamic> json) => AssetInvite(
    id: json['id'] as String? ?? '',
    token: json['token'] as String? ?? '',
    assetId: json['asset_id'] as String? ?? '',
    label: json['label'] as String? ?? '',
    maxUses: (json['max_uses'] as num?)?.toInt() ?? 0,
    useCount: (json['use_count'] as num?)?.toInt() ?? 0,
    createdAt: json['created_at'] as String? ?? '',
    revoked: json['revoked'] == true,
  );
}

class AssetAccessRequest {
  final String id;
  final String assetId;
  final Map<String, String> requesterInfo;
  final String status; // "pending" | "approved" | "denied"
  final String createdAt;
  final String? resolvedAt;

  const AssetAccessRequest({
    required this.id,
    required this.assetId,
    this.requesterInfo = const {},
    this.status = 'pending',
    this.createdAt = '',
    this.resolvedAt,
  });

  factory AssetAccessRequest.fromJson(Map<String, dynamic> json) => AssetAccessRequest(
    id: json['id'] as String? ?? '',
    assetId: json['asset_id'] as String? ?? '',
    requesterInfo: (json['requester_info'] as Map<String, dynamic>?)
        ?.map((k, v) => MapEntry(k, v?.toString() ?? '')) ?? {},
    status: json['status'] as String? ?? 'pending',
    createdAt: json['created_at'] as String? ?? '',
    resolvedAt: json['resolved_at'] as String?,
  );
}

class AssetMember {
  final String assetId;
  final String pairwiseAid;
  final String joinedAt;
  final String inviteToken;

  const AssetMember({
    required this.assetId,
    required this.pairwiseAid,
    this.joinedAt = '',
    this.inviteToken = '',
  });

  factory AssetMember.fromJson(Map<String, dynamic> json) => AssetMember(
    assetId: json['asset_id'] as String? ?? '',
    pairwiseAid: json['pairwise_aid'] as String? ?? '',
    joinedAt: json['joined_at'] as String? ?? '',
    inviteToken: json['invite_token'] as String? ?? '',
  );
}

/// Who an identity answers to, as its own key event log says.
class IdentityOwners {
  final String aid;
  final List<String> owners;

  const IdentityOwners({required this.aid, this.owners = const []});

  factory IdentityOwners.fromJson(Map<String, dynamic> json) => IdentityOwners(
        aid: json['aid'] ?? '',
        owners: ((json['owners'] as List<dynamic>?) ?? const [])
            .map((o) => o.toString())
            .toList(),
      );
}

/// One attempt to change who controls an identity.
///
/// The identity keeps working throughout. Nothing changes until every
/// invited owner has accepted — a half-applied ownership change would leave
/// some people believing they own something they do not.
class OwnerCeremony {
  final String id;
  final int threshold;
  final List<CeremonyInvitee> invited;

  /// collecting · applied · failed · abandoned
  final String status;

  /// Why it failed, in words somebody can act on. A ceremony that failed and
  /// does not say why leaves everyone unsure whether control actually
  /// changed.
  final String detail;

  /// The rotation that made it real, so this and the key log can be reconciled.
  final String rotationSaid;

  /// This ceremony drops the identity's own key: see [CoreService.startOwnerCeremony].
  final bool handOver;

  /// This ceremony gives the organisation's machine a new key: its routine
  /// change of key, or a waiting machine replacing a lost one
  /// ([replacementOf]).
  final bool newMachineKey;

  /// The owners named now whom this ceremony's rotation no longer names.
  final List<String> remove;

  /// Where this ceremony runs on a waiting machine taking the place of an
  /// organisation's machine lost with no backup: that organisation. Empty for
  /// a ceremony of an identity held here.
  final String replacementOf;

  bool get isAReplacement => replacementOf.isNotEmpty;

  /// While [isSigning], which rotation is waiting for the owners' devices: "rot1"
  /// or "rot2".
  final String stage;

  /// When the rotation being signed was prepared, so a screen can say how long it
  /// has been waiting. Null before there is one.
  final DateTime? stageSince;

  const OwnerCeremony({
    required this.id,
    this.threshold = 0,
    this.invited = const [],
    this.status = '',
    this.detail = '',
    this.rotationSaid = '',
    this.handOver = false,
    this.newMachineKey = false,
    this.remove = const [],
    this.replacementOf = '',
    this.stage = '',
    this.stageSince,
  });

  bool get isCollecting => status == 'collecting';

  /// Everyone has accepted and the rotation is waiting for their devices to sign it.
  bool get isSigning => status == 'signing';

  /// Whose device has still to sign the rotation waiting.
  List<CeremonyInvitee> get yetToSign =>
      invited.where((i) => i.signedStage != stage).toList();
  bool get isApplied => status == 'applied';
  bool get hasFailed => status == 'failed';

  /// Who has not scanned yet.
  List<CeremonyInvitee> get outstanding =>
      invited.where((i) => !i.accepted).toList();

  factory OwnerCeremony.fromJson(Map<String, dynamic> json) => OwnerCeremony(
        id: json['id'] ?? '',
        threshold: json['threshold'] ?? 0,
        invited: ((json['invited'] as List<dynamic>?) ?? const [])
            .map((i) => CeremonyInvitee.fromJson(i as Map<String, dynamic>))
            .toList(),
        status: json['status'] ?? '',
        detail: json['detail'] ?? '',
        rotationSaid: json['rotation_said'] ?? '',
        handOver: json['hand_over'] == true,
        newMachineKey: json['new_machine_key'] == true,
        remove: [for (final r in (json['remove'] as List? ?? const [])) '$r'],
        replacementOf: json['replacement'] is Map
            ? '${(json['replacement'] as Map)['organisation'] ?? ''}'
            : '',
        stage: json['stage'] ?? '',
        stageSince: _timeOrNull(json['stage_since']),
      );
}

/// A time the Identity Agent wrote, or null where it wrote none (or something
/// that is not one): an unset time is left out of its answers, not written as
/// the year 1.
DateTime? _timeOrNull(Object? v) => v is String && v.isNotEmpty ? DateTime.tryParse(v) : null;

/// One person being brought in as an owner.
class CeremonyInvitee {
  final String name;

  /// What becomes their QR code. One each — a shared code could be scanned
  /// twice by the same person and leave a place at the table unfilled.
  final String inviteUrl;

  /// Filled in when they accept, from their own device. No key material ever
  /// crosses the wire; these are public halves.
  final String pairwiseAid;
  final String publicKey;
  final String acceptedAt;

  /// The rotation ("rot1" or "rot2") this person's device last signed.
  final String signedStage;

  /// An owner the identity's log names now, rather than a person being
  /// brought in, and the owner identity it names ([ownerAid]; for a person
  /// brought in, set once they accept).
  final bool existing;
  final String ownerAid;

  /// When their invite's code was last used to read the ceremony, or null if it
  /// has not been. It shows the code was used, which is not the same as the
  /// person having opened the Identity Agent app and seen anything: the routes are reached by
  /// the code alone, which travels in the invite link. Say "a look was recorded",
  /// never "they saw it".
  final DateTime? lastSeenAt;

  const CeremonyInvitee({
    this.name = '',
    this.inviteUrl = '',
    this.pairwiseAid = '',
    this.publicKey = '',
    this.acceptedAt = '',
    this.signedStage = '',
    this.existing = false,
    this.ownerAid = '',
    this.lastSeenAt,
  });

  bool get accepted => pairwiseAid.isNotEmpty && publicKey.isNotEmpty;

  factory CeremonyInvitee.fromJson(Map<String, dynamic> json) => CeremonyInvitee(
        name: json['name'] ?? '',
        inviteUrl: json['invite_url'] ?? '',
        pairwiseAid: json['pairwise_aid'] ?? '',
        publicKey: json['public_key'] ?? '',
        acceptedAt: json['accepted_at'] ?? '',
        signedStage: json['signed_stage'] ?? '',
        existing: json['existing'] == true,
        ownerAid: json['owner_aid'] ?? '',
        lastSeenAt: _timeOrNull(json['last_seen_at']),
      );
}

/// This agent exists, and you are not the one who may set it up.
///
/// Thrown when the agent refuses a request that only its owner may make. It is
/// a distinct type rather than a status code because the right thing to show
/// somebody is completely different: an agent nobody has claimed is waiting to
/// be claimed by whoever it was set up for, and telling them to create an
/// identity here is both wrong and a dead end.
class AgentNotYoursException implements Exception {
  const AgentNotYoursException();

  @override
  String toString() =>
      'This agent will only answer to the person it was set up for.';
}

/// A machine this identity has adopted, as its owner knows it.
///
/// The identifier is the one the machine minted for itself before any owner
/// existed — the only stable thing about it. Its address moves over its life
/// and its name is whatever a person decided to call it.
class AdoptedAgent {
  const AdoptedAgent({
    required this.aid,
    required this.signsAsAid,
    required this.url,
    required this.kind,
    this.label = '',
    this.sealed = false,
    this.measurement = '',
    this.ownerAid = '',
    this.adoptedAt = '',
    this.lastSeenAt = '',
    this.standing = 'named_not_anchored',
  });

  final String aid;

  /// What founding it established: 'anchored' where the owner identity's own
  /// key log anchors it, 'confirmed' where witnesses also hold both logs, and
  /// 'named_not_anchored' otherwise. A machine that is named and not anchored
  /// is never shown or used as one of yours.
  final String standing;

  /// Whether the owner identity's log anchors this machine.
  bool get isAnchored => standing == 'anchored' || standing == 'confirmed';

  /// What it signs as, under this owner's authority.
  final String signsAsAid;

  /// Where it is reached. Expected to change; the identifier is not.
  final String url;

  /// 'individual' or 'organization' — which agent it runs.
  final String kind;

  /// What its owner calls it. Empty until somebody names it, which is better
  /// than inventing a name they then have to correct.
  final String label;

  /// Whether the hardware proved itself when this machine was adopted, and
  /// what it was running. Recorded then rather than asked for now: asking the
  /// machine means trusting what it says about itself.
  final bool sealed;
  final String measurement;

  /// Which identity of yours this machine answers to. Needed to speak to it at
  /// all: it recognises this one and no other.
  final String ownerAid;

  final String adoptedAt;
  final String lastSeenAt;

  factory AdoptedAgent.fromJson(Map<String, dynamic> json) => AdoptedAgent(
        aid: (json['aid'] ?? '') as String,
        signsAsAid: (json['signs_as_aid'] ?? json['delegated_aid'] ?? '') as String,
        url: (json['url'] ?? '') as String,
        kind: (json['kind'] ?? 'individual') as String,
        label: (json['label'] ?? '') as String,
        sealed: (json['sealed'] ?? false) as bool,
        measurement: (json['measurement'] ?? '') as String,
        ownerAid: (json['owner_aid'] ?? '') as String,
        standing: (json['standing'] ?? 'named_not_anchored') as String,
        adoptedAt: (json['adopted_at'] ?? '') as String,
        lastSeenAt: (json['last_seen_at'] ?? '') as String,
      );

  /// What to call this machine on screen. Falls back to something a person can
  /// recognise rather than an identifier they cannot.
  String get displayName {
    if (label.isNotEmpty) return label;
    if (url.isNotEmpty) {
      final host = Uri.tryParse(url)?.host ?? '';
      if (host.isNotEmpty) return host;
    }
    return kind == 'organization' ? 'Organisation agent' : 'Agent';
  }
}


/// What an agent reports about its own foundations.
///
/// Every field that can be checked carries one of three answers — verified,
/// unknown, absent — because "nobody could check" and "checked, and it is not
/// there" are different facts and only one of them is a reason to stop.
class AttestationLineageDto {
  const AttestationLineageDto({
    required this.deviceName,
    required this.sealedHardware,
    this.chipVendor = '',
    this.chipId = '',
    this.chainVerified = 'unknown',
    this.reportSignatureVerified = 'unknown',
    this.measurement = '',
    this.buildName = '',
    this.measurementMatchesExpected = 'unknown',
    this.debugDisabled = 'unknown',
    this.diskEncrypted = 'unknown',
    this.ownerRecoveryPresent = 'unknown',
    this.hardwareKeyProtection = 'unknown',
    this.hardwareKeyName = '',
    this.signsAsAid = '',
    this.ownerAid = '',
    this.checkedAt = '',
  });

  final String deviceName;
  final bool sealedHardware;
  final String chipVendor;
  final String chipId;
  final String chainVerified;
  final String reportSignatureVerified;
  final String measurement;
  final String buildName;
  final String measurementMatchesExpected;
  final String debugDisabled;
  final String diskEncrypted;
  final String ownerRecoveryPresent;
  final String hardwareKeyProtection;
  final String hardwareKeyName;
  final String signsAsAid;
  final String ownerAid;
  final String checkedAt;

  static String _s(Map<String, dynamic> j, String k, [String d = '']) =>
      (j[k] ?? d) as String;

  factory AttestationLineageDto.fromJson(Map<String, dynamic> json) =>
      AttestationLineageDto(
        deviceName: _s(json, 'device_name', 'This computer'),
        sealedHardware: (json['sealed_hardware'] ?? false) as bool,
        chipVendor: _s(json, 'chip_vendor'),
        chipId: _s(json, 'chip_id'),
        chainVerified: _s(json, 'chain_verified', 'unknown'),
        reportSignatureVerified: _s(json, 'report_signature_verified', 'unknown'),
        measurement: _s(json, 'measurement'),
        buildName: _s(json, 'build_name'),
        measurementMatchesExpected:
            _s(json, 'measurement_matches_expected', 'unknown'),
        debugDisabled: _s(json, 'debug_disabled', 'unknown'),
        diskEncrypted: _s(json, 'disk_encrypted', 'unknown'),
        ownerRecoveryPresent: _s(json, 'owner_recovery_present', 'unknown'),
        hardwareKeyProtection: _s(json, 'hardware_key_protection', 'unknown'),
        hardwareKeyName: _s(json, 'hardware_key_name'),
        signsAsAid: _s(json, 'signs_as_aid').isNotEmpty
            ? _s(json, 'signs_as_aid')
            : _s(json, 'delegated_aid'),
        ownerAid: _s(json, 'owner_aid'),
        checkedAt: _s(json, 'checked_at'),
      );
}

/// A standing offer to pair the computer it came from.
class ComputerPairingOffer {
  const ComputerPairingOffer({
    required this.code,
    required this.validFor,
    this.address = '',
  });

  /// Shown on this computer's screen and typed or scanned into the device
  /// holding the identity that will own it. Never sent anywhere by this app.
  final String code;

  /// How long it stands, shown as a countdown so somebody who walked away
  /// knows to ask for a new one.
  final Duration validFor;

  /// Where another device can reach this computer.
  ///
  /// From the agent rather than from this app: the app talks to it over
  /// loopback, which is the one address that would send a phone to itself.
  final String address;
}

/// What has become of the code a computer is showing.
class ThisComputersPairing {
  const ThisComputersPairing({
    required this.code,
    required this.remaining,
    required this.claimedBy,
    required this.paired,
    this.address = '',
  });

  final String code;
  final Duration remaining;

  /// The identity that said it will claim this machine. Empty until somebody
  /// scans. Shown on screen so a claim by anybody else is visible at once.
  final String claimedBy;

  /// Whether the machine now has an identity of its own.
  final bool paired;

  /// Where another device can reach this computer.
  final String address;
}


/// The inviting app could not be asked, or refused. [statusCode] and [message]
/// are the reason, written for the person.
class InvitingAppRefused implements Exception {
  const InvitingAppRefused(this.statusCode, this.message);
  final int statusCode;
  final String message;

  /// A server-side or network failure that a later ask may not repeat. A 4xx is
  /// an answer, and asking again gets the same one.
  bool get retryable => statusCode >= 500;

  @override
  String toString() => message;
}

/// A founding of a machine as the core keeps it, read from what the founding
/// routes answer.
class FoundingAttempt {
  const FoundingAttempt({
    required this.id,
    required this.state,
    this.reason = '',
    this.error = '',
    this.machineUrl = '',
    this.machineAid = '',
    this.ownerAid = '',
    this.standing = '',
    this.expiresAt = '',
    this.uncheckedMeasurement = '',
  });

  final String id;

  /// founded, refused, expired or abandoned when it has ended; otherwise the
  /// step it resumes from (started, offered, prepare_sent, checked, anchored,
  /// commit_sent, committed).
  final String state;

  /// A code to switch on. What a resumable attempt waits for:
  /// waiting_for_machine, waiting_for_attestation_service,
  /// waiting_for_owner_log, waiting_for_witnesses, waiting_for_proof,
  /// cannot_sign (this device could not sign the request yet). Why it ended:
  /// update_needed, machine_refused, attestation_refused,
  /// unreadable_measurement, owner_identity_cannot_anchor,
  /// check_failed:<the check of the prepared founding that failed>, expired,
  /// abandoned, abandoned_outcome_unknown (resuming asks the machine again),
  /// founded_before_abandon (the machine had committed, so it was founded),
  /// internal. A code not listed here is passed through as the core sent it.
  final String reason;

  /// The same in words, for a person.
  final String error;
  final String machineUrl;
  final String machineAid;
  final String ownerAid;

  /// anchored or confirmed, once founded.
  final String standing;

  /// When a prepared founding expires, while it waits for its commit.
  final String expiresAt;

  /// The machine's launch measurement, in hex, where a development build
  /// founded on it without the measurement being on any list (the report
  /// chained to the hardware vendor, so its software was not checked). Empty
  /// otherwise, and always in a production build, which refuses instead.
  final String uncheckedMeasurement;

  bool get hasEnded => const {'founded', 'refused', 'expired', 'abandoned'}.contains(state);
  bool get needsAnUpdate => reason == 'update_needed';

  /// The check of the prepared founding that failed, or '' where none did.
  String get failedCheck => reason.startsWith('check_failed:') ? reason.substring('check_failed:'.length) : '';

  factory FoundingAttempt.fromJson(Map<String, dynamic> json) => FoundingAttempt(
        id: (json['attempt_id'] ?? '') as String,
        state: (json['state'] ?? '') as String,
        reason: (json['reason'] ?? '') as String,
        error: (json['error'] ?? '') as String,
        machineUrl: (json['machine_url'] ?? '') as String,
        machineAid: (json['machine_aid'] ?? '') as String,
        ownerAid: (json['owner_aid'] ?? '') as String,
        standing: (json['standing'] ?? '') as String,
        expiresAt: (json['expires_at'] ?? '') as String,
        uncheckedMeasurement: (json['unchecked_measurement'] ?? '') as String,
      );
}

/// One owner an ownership ceremony brings in, as this device's own Identity
/// Agent checked them (`CoreService.checkTheOwnersBroughtIn`).
class IncomingOwnerChecked {
  const IncomingOwnerChecked(
      {required this.aid, this.name = '', this.code = '', this.refused = ''});

  /// The owner identity.
  final String aid;

  /// The name their binding statement carries; empty where they gave none
  /// or the statement does not hold.
  final String name;

  /// The comparison code of their statement, which the person compares with
  /// the code that owner's own phone shows and confirms only if they match.
  final String code;

  /// Why their statement does not hold, or empty.
  final String refused;

  factory IncomingOwnerChecked.fromJson(Map<String, dynamic> j) =>
      IncomingOwnerChecked(
        aid: '${j['aid'] ?? ''}',
        name: '${j['name'] ?? ''}',
        code: '${j['code'] ?? ''}',
        refused: '${j['refused'] ?? ''}',
      );
}
