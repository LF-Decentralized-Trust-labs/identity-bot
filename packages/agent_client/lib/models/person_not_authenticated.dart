import 'dart:convert';

/// This device did not sign an approval, because it is not sure enough, or was
/// not checked recently enough, that the person at it is the one the identity
/// belongs to. Nothing was signed or sent.
///
/// The front end hands the person to the authentication provider and lets them
/// approve the same request again. How they prove who they are is the
/// provider's choice, never the front end's.
class PersonNotAuthenticated implements Exception {
  const PersonNotAuthenticated(
      {required this.message, required this.needsScore});

  /// The core's sentence, for a front end with no words of its own.
  final String message;

  /// The score the action needs.
  final int needsScore;

  static const reason = 'person_not_authenticated';

  /// The refusal in an answer from the core, or null where it is another one.
  static PersonNotAuthenticated? of(int statusCode, String body) {
    if (statusCode != 403) return null;
    try {
      final said = jsonDecode(body);
      if (said is! Map || said['reason'] != reason) return null;
      final needs = said['needs_score'];
      return PersonNotAuthenticated(
          message: '${said['error'] ?? ''}',
          needsScore: needs is int ? needs : 0);
    } on FormatException {
      return null;
    }
  }

  @override
  String toString() => message;
}
