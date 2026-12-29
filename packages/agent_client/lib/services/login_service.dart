import 'dart:convert';
import 'package:http/http.dart' as http;
import 'the_agent_this_app_talks_to.dart';

/// One credential the site asks you to present, as the consent screen needs to
/// describe it: what is asked, whether it is optional, and whether approving
/// would actually present something.
class LoginCredentialRequest {
  final String schemaSaid;
  final bool required;
  final bool held;

  const LoginCredentialRequest({
    required this.schemaSaid,
    this.required = false,
    this.held = false,
  });

  factory LoginCredentialRequest.fromJson(Map<String, dynamic> json) {
    return LoginCredentialRequest(
      schemaSaid: json['schema_said']?.toString() ?? '',
      required: json['required'] == true,
      held: json['held'] == true,
    );
  }

  String get shortSaid =>
      schemaSaid.length > 12 ? '${schemaSaid.substring(0, 12)}\u2026' : schemaSaid;

  /// What approving would actually do — including presenting nothing, which is
  /// what a user needs to see before a site refuses them for it.
  String get consentValue {
    if (held) return required ? 'required — will be presented' : 'optional — will be presented';
    return required
        ? 'required — you hold none, sign-in may be refused'
        : 'optional — you hold none, nothing presented';
  }
}

/// Set when the site asks for a trust-score attestation. Nothing measures a
/// score yet, so the person has none.
class LoginScoreRequest {
  final String minBand;
  final int minScore;
  final bool required;

  const LoginScoreRequest({
    this.minBand = '',
    this.minScore = 0,
    this.required = false,
  });

  factory LoginScoreRequest.fromJson(Map<String, dynamic> json) {
    return LoginScoreRequest(
      minBand: json['min_band']?.toString() ?? '',
      minScore: (json['min_score'] as num?)?.toInt() ?? 0,
      required: json['required'] == true,
    );
  }

  /// What approving would actually do about the score, in the core's words.
  String get consentValue {
    final v = required
        ? 'required; you have none, so no sign-in will be sent'
        : 'you have none, and the site is told that nobody has measured one';
    if (const ['red', 'amber', 'green'].contains(minBand)) {
      return '$v (site asks for band $minBand or better)';
    }
    // The site's own text, which finishes no sentence here.
    if (minBand.isNotEmpty) return '$v (site asks for a band that does not exist)';
    return minScore > 0 ? '$v (site asks for $minScore or better)' : v;
  }
}

class LoginPreview {
  final String sessionToken;
  final String rpSessionUrl;
  final String siteAid;
  final String siteOobi;

  /// What the site calls itself, which nothing checks. A consent screen names
  /// [askedFrom], and shows this only as the site's own word.
  final String audience;

  /// The address the sign-in was fetched from and the answer goes to, whole;
  /// empty from a core that does not say.
  final String askedFrom;
  final List<String> requestedDisclosures;
  final Map<String, String> disclosurePreview;
  final String expiry;
  final String? pairwiseAid;

  /// The rest of what the site asks for. A consent screen that lists only the
  /// profile fields describes a smaller request than the one being approved.
  final List<LoginCredentialRequest> requestedCredentials;
  final LoginScoreRequest? requestedScore;

  /// The kind of front end the sign-in is for (`browser` or `installed_app`),
  /// as the core names it; empty when it did not say.
  final String frontEnd;

  /// True when approving lets the front end's key speak for the person until
  /// they or the app's owner end it (an installed app's grant). The consent
  /// screen says so before the person approves.
  final bool lastsUntilEnded;

  /// The kind of device an installed app's key was proved to be held on
  /// (`android`, `apple`, `tpm` or `virtual_tpm`), which the core checked, and the label the
  /// installed app gave its device, which nothing proves: show the name as the
  /// installed app's word. Both are empty when the sign-in names no device.
  final String devicePlatform;
  final String deviceName;

  LoginPreview({
    required this.sessionToken,
    required this.rpSessionUrl,
    required this.siteAid,
    required this.siteOobi,
    required this.audience,
    this.askedFrom = '',
    required this.requestedDisclosures,
    required this.disclosurePreview,
    required this.expiry,
    this.pairwiseAid,
    this.requestedCredentials = const [],
    this.requestedScore,
    this.frontEnd = '',
    this.lastsUntilEnded = false,
    this.devicePlatform = '',
    this.deviceName = '',
  });

  factory LoginPreview.fromJson(Map<String, dynamic> json) {
    return LoginPreview(
      sessionToken: json['session_token'] ?? '',
      rpSessionUrl: json['rp_session_url'] ?? '',
      siteAid: json['site_aid'] ?? '',
      siteOobi: json['site_oobi'] ?? '',
      audience: json['audience'] ?? '',
      askedFrom: json['asked_from'] as String? ?? '',
      requestedDisclosures:
          List<String>.from(json['requested_disclosures'] ?? []),
      disclosurePreview: Map<String, String>.from(
        (json['disclosure_preview'] as Map?)?.map(
              (k, v) => MapEntry(k.toString(), v.toString()),
            ) ??
            {},
      ),
      expiry: json['expiry'] ?? '',
      pairwiseAid: json['pairwise_aid'],
      frontEnd: json['front_end'] as String? ?? '',
      lastsUntilEnded: json['lasts_until_ended'] == true,
      devicePlatform: json['device_platform'] as String? ?? '',
      deviceName: json['device_name'] as String? ?? '',
      requestedCredentials: ((json['requested_credentials'] as List<dynamic>?) ?? [])
          .map((e) => LoginCredentialRequest.fromJson(e as Map<String, dynamic>))
          .toList(),
      requestedScore: json['requested_score'] == null
          ? null
          : LoginScoreRequest.fromJson(
              json['requested_score'] as Map<String, dynamic>),
    );
  }

  /// Who is asking: the whole address the sign-in came from, never the name
  /// the site gives itself.
  String get siteLabel {
    if (askedFrom.isNotEmpty) return askedFrom;
    if (rpSessionUrl.isNotEmpty) return rpSessionUrl;
    return siteAid.length > 12 ? '${siteAid.substring(0, 12)}...' : siteAid;
  }
}

class LoginService {
  final String baseUrl;
  final http.Client _client;

  LoginService({String? baseUrl, http.Client? client})
      // The agent, not this computer: signing in somewhere is done AS the
      // identity, and the key that does it is wherever the identity lives.
      : baseUrl = baseUrl ?? TheAgentThisAppTalksTo.origin,
        _client = client ?? TheAgentThisAppTalksTo.clientFor(baseUrl);

  Uri _uri(String path) => Uri.parse('$baseUrl/api/login$path');

  Future<LoginPreview> preview({
    required String sessionToken,
    required String rpSessionUrl,
  }) async {
    final resp = await _client.post(
      _uri('/preview'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'session_token': sessionToken,
        'rp_session_url': rpSessionUrl,
      }),
    );
    if (resp.statusCode != 200) {
      throw Exception('login preview failed: ${resp.statusCode} ${resp.body}');
    }
    return LoginPreview.fromJson(jsonDecode(resp.body));
  }

  Future<Map<String, dynamic>> approve({
    required String sessionToken,
    required String rpSessionUrl,
  }) async {
    final resp = await _client.post(
      _uri('/approve'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'session_token': sessionToken,
        'rp_session_url': rpSessionUrl,
      }),
    );
    if (resp.statusCode != 200) {
      throw Exception('login approve failed: ${resp.statusCode} ${resp.body}');
    }
    return Map<String, dynamic>.from(jsonDecode(resp.body));
  }

  Future<void> decline({
    required String sessionToken,
    required String rpSessionUrl,
  }) async {
    final resp = await _client.post(
      _uri('/decline'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({
        'session_token': sessionToken,
        'rp_session_url': rpSessionUrl,
      }),
    );
    if (resp.statusCode != 200) {
      throw Exception('login decline failed: ${resp.statusCode}');
    }
  }

  void dispose() => _client.close();
}