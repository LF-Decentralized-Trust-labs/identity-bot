/// What waits for this person's answer, as `GET /api/waiting-requests` gives
/// it: every request the core read and checked, and every asker it could not
/// list. An asker that did not answer is never the same as nothing waiting.
class WaitingRequests {
  final List<WaitingRequest> requests;
  final List<WaitingTrouble> troubles;

  const WaitingRequests({this.requests = const [], this.troubles = const []});

  /// Throws a [FormatException] where either list is missing, since an answer
  /// without one does not say that nothing waits.
  factory WaitingRequests.fromJson(Map<String, dynamic> json) {
    final requests = json['requests'], troubles = json['troubles'];
    if (requests is! List || troubles is! List) {
      throw const FormatException('this does not say what waits');
    }
    return WaitingRequests(
      requests: [
        for (final r in requests)
          WaitingRequest.fromJson(r as Map<String, dynamic>),
      ],
      troubles: [
        for (final t in troubles)
          WaitingTrouble.fromJson(t as Map<String, dynamic>),
      ],
    );
  }
}

/// One request that waits for this person. [url] opens it, given to
/// `CoreService.scanDecode` as a scanned one is.
class WaitingRequest {
  final String from;
  final String fromName;
  final String action;

  /// What is asked in a few words, "Create AI agent"; empty where the asker
  /// gave none.
  final String name;
  final String url;
  final DateTime? expires;

  const WaitingRequest({
    required this.from,
    required this.fromName,
    required this.action,
    required this.name,
    required this.url,
    this.expires,
  });

  factory WaitingRequest.fromJson(Map<String, dynamic> json) => WaitingRequest(
        from: json['from']?.toString() ?? '',
        fromName: json['from_name']?.toString() ?? '',
        action: json['action']?.toString() ?? '',
        name: json['name']?.toString() ?? '',
        url: json['url'] as String,
        expires: DateTime.tryParse(json['expires']?.toString() ?? ''),
      );
}

/// Why an asker's requests are not listed, or not all of them.
enum WaitingTroubleWhy {
  /// No answer of its own came in time, or not a list, or not every request.
  noAnswer,

  /// Its clock and this device's are too far apart for either to accept what
  /// the other makes.
  clocksDiffer,

  /// It listed a request that did not pass this device's checks.
  notChecked,
}

class WaitingTrouble {
  final String from;
  final String fromName;
  final WaitingTroubleWhy why;

  const WaitingTrouble(
      {required this.from, required this.fromName, required this.why});

  factory WaitingTrouble.fromJson(Map<String, dynamic> json) => WaitingTrouble(
        from: json['from']?.toString() ?? '',
        fromName: json['from_name']?.toString() ?? '',
        why: switch (json['why']) {
          'clocks_differ' => WaitingTroubleWhy.clocksDiffer,
          'not_checked' => WaitingTroubleWhy.notChecked,
          _ => WaitingTroubleWhy.noAnswer,
        },
      );
}
