import 'dart:convert';

import 'package:http/http.dart' as http;

/// The owner's half of authorising a computer: reading what it offers, and
/// telling the agent it may act.
///
/// This runs on the device holding the identity's key — normally a phone. It is
/// the only party that can do this. An agent cannot authorise its own
/// controllers: it holds the identity's keys and no authority to widen who may
/// use them, and one that could be talked into it would widen them for an
/// attacker without the person ever being asked.
///
/// WHAT THE PERSON IS ASKED IS ONE THING: is this a computer you keep, or one
/// you are using for now. Everything else is derived. The question is put that
/// way — rather than "will you still be using this" — because the answer only
/// matters through its consequence, so the consequence is what the options say.
class ApprovingAMachineToActForYou {
  ApprovingAMachineToActForYou({
    required this.agentOrigin,
    required http.Client client,
  }) : _client = client;

  /// The agent that will hold the grant — the machine the identity lives on,
  /// which is not the machine being authorised.
  final String agentOrigin;

  /// Signs as the owner. The grant route is owner-only and this is the whole
  /// reason: it must be the key-holding device asking.
  final http.Client _client;

  /// Tells the agent this machine may act, at the grade the person chose.
  ///
  /// Name the grade one of two ways: [theyAreKeepingIt] when the person is
  /// being asked, or [grade] (`enrolled` or `scoped`) when it is already
  /// known, as for a machine the agent lists as waiting for approval. Exactly
  /// one of the two.
  ///
  /// [expiresAt] and [signer] are sent only when given, and approving a machine
  /// the agent already knows MUST pass back the ones it listed. Without
  /// [expiresAt] a borrowed machine is given a brand-new full window, so
  /// approving it would extend its time; without [signer] the agent falls back
  /// to the organisation's only signer, which can change whom the machine
  /// speaks for.
  ///
  /// A machine needs the note the scan answered with
  /// ([AMachineAsking.approvalNote]) wherever it is given something it doesn't
  /// have now, and is refused without it (426). One whose authorisation still
  /// runs, and whose grant stands, can be renewed without, but not turned from
  /// borrowed into kept.
  ///
  /// Returns nothing useful on purpose. What matters afterwards is what the
  /// AGENT thinks, and the machine finds that out by asking the agent — there is
  /// no channel from here to it, and inventing one would mean a push path to a
  /// computer this device has never spoken to.
  Future<void> approve({
    required AMachineAsking machine,
    required String label,
    bool? theyAreKeepingIt,
    String? grade,
    DateTime? expiresAt,
    String? signer,
  }) async {
    if (label.trim().isEmpty) {
      throw ArgumentError(
          'a machine needs a name you will recognise, or you will not know '
          'which one to remove later');
    }
    if ((theyAreKeepingIt == null) == (grade == null)) {
      throw ArgumentError(
          'say the grade one way: theyAreKeepingIt, or grade, not both and '
          'not neither');
    }
    final res = await _client.post(
      Uri.parse('$agentOrigin/api/controllers'),
      headers: const {'Content-Type': 'application/json'},
      body: jsonEncode({
        'controller_aid': machine.aid,
        'public_key': machine.publicKey,
        'label': label.trim(),
        // The two grades differ in how permanent the record is, and in nothing
        // else today. Both hold their own key, both are named the same way, both
        // can be removed.
        'grade': grade ?? (theyAreKeepingIt! ? 'enrolled' : 'scoped'),
        if (expiresAt != null) 'expires_at': expiresAt.toUtc().toIso8601String(),
        if (signer != null && signer.trim().isNotEmpty) 'signer': signer.trim(),
        if (machine.approvalNote.isNotEmpty)
          'approval_note': machine.approvalNote,
        // Said in the clear too, because the Identity Agent can't read the note:
        // one a relay handed this to by mistake or on purpose refuses it.
        if (machine.agentAid.isNotEmpty) 'agent_aid': machine.agentAid,
      }),
    );
    if (res.statusCode != 200) {
      throw ApprovalRefused(res.statusCode, res.body);
    }
  }

  /// Takes a machine's authorisation away.
  ///
  /// Needs nothing to be reachable. The machine never held anything of the
  /// identity's, so removing the record is the whole of it — which is what makes
  /// this work for a laptop somebody no longer has.
  Future<void> revoke(String controllerAID) async {
    final res = await _client.delete(
      Uri.parse('$agentOrigin/api/controllers/${Uri.encodeComponent(controllerAID)}'),
    );
    if (res.statusCode != 200) {
      throw ApprovalRefused(res.statusCode, res.body);
    }
  }

  /// Every machine that may act for this identity, for the screen that shows
  /// them. Includes ones whose authorisation has ended, marked — a machine that
  /// stopped is something the person may still want to see.
  Future<List<AnApprovedMachine>> theMachinesThatMayAct() async {
    final res = await _client.get(Uri.parse('$agentOrigin/api/controllers'));
    if (res.statusCode != 200) {
      throw ApprovalRefused(res.statusCode, res.body);
    }
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    return ((body['controllers'] ?? []) as List)
        .map((e) => AnApprovedMachine.fromJson(e as Map<String, dynamic>))
        .toList();
  }
}

/// A computer asking to act for an identity.
class AMachineAsking {
  const AMachineAsking({
    required this.aid,
    required this.publicKey,
    this.protectedBy = '',
    this.suggestedLabel = '',
    this.agentOrigin = '',
    this.orgName = '',
    this.grade = '',
    this.approvalNote = '',
    this.agentAid = '',
  });

  /// The scan gate's action name for a computer asking to act for an identity
  /// (action code 8, ADR-041 Amendment 1). A decoded preview with this action
  /// is approved through [ApprovingAMachineToActForYou.approve], never by the
  /// scan alone.
  static const action = 'act_for_identity';
  static const actionCode = 8;

  /// The machine an approved scan of a computer's short code names, or null
  /// when the answer is not one.
  ///
  /// [executeResult] is what `POST /api/scan/execute` answered for that code
  /// after the person approved. The owner's Identity Agent has already checked
  /// the computer's signature over its offer, that it is fresh, and that it was
  /// served by the Identity Agent it names. Approving on the scan gate grants
  /// nothing (`granted` is false): the grant is the owner's own signed request,
  /// [ApprovingAMachineToActForYou.approve], to the Identity Agent this
  /// device owns for which [isFor] is true, with [grade] as the grade.
  static AMachineAsking? fromApprovedScan(Map<String, dynamic> executeResult) {
    if (executeResult['approved'] != true) return null;
    final m = executeResult['machine'];
    if (m is! Map) return null;
    final aid = (m['controller_aid'] ?? '').toString();
    final key = (m['public_key'] ?? '').toString();
    final origin = (m['agent_origin'] ?? '').toString();
    if (aid.isEmpty || key.isEmpty || origin.isEmpty) return null;
    return AMachineAsking(
      aid: aid,
      publicKey: key,
      protectedBy: (m['protected_by'] ?? '').toString(),
      suggestedLabel: (m['label'] ?? '').toString(),
      agentOrigin: origin,
      orgName: (m['org_name'] ?? '').toString(),
      grade: (m['grade'] ?? '').toString(),
      approvalNote: (m['approval_note'] ?? '').toString(),
      agentAid: (m['agent_aid'] ?? '').toString(),
    );
  }

  /// Which identity the owner approved this machine for, locked so that only
  /// the machine whose code was scanned can read it (ADR-041 Amendment 3).
  /// [ApprovingAMachineToActForYou.approve] passes it on. Empty for a machine
  /// that was not scanned.
  final String approvalNote;

  /// Which of the owner's identities the machine was approved for, from this
  /// device's own records.
  final String agentAid;

  final String aid;
  final String publicKey;

  /// What is holding the private half — "Apple Secure Enclave" and so on. Shown
  /// to the person, because "this computer can keep a key to itself" is the
  /// thing that makes authorising it reasonable at all.
  final String protectedBy;

  /// What the machine calls itself. A suggestion only: the person names it, and
  /// a machine that could name itself in somebody's device list could name
  /// itself something reassuring.
  final String suggestedLabel;

  /// Which Identity Agent this machine says it is asking.
  ///
  /// The grant is written on the agent, so this device has to know which one —
  /// and it cannot work that out, because the person is standing at the other
  /// computer and this device has never seen the ceremony.
  ///
  /// A CLAIM, NEVER AN INSTRUCTION. What this device does with it is look for
  /// it among the machines it actually owns; a code naming somebody else's
  /// agent matches nothing and gets no further. Treating it as an instruction
  /// would let a code somebody photographed send this device's grant wherever
  /// it liked.
  final String agentOrigin;

  /// The organisation the computer says it is asking to connect to. Display
  /// only, like [suggestedLabel].
  final String orgName;

  /// What the person chose on the scan's consent screen: `scoped` (using it for
  /// now) or `enrolled` (keeping it). Empty when it was not chosen there, and
  /// then the grant must be asked for some other way. Pass it to
  /// [ApprovingAMachineToActForYou.approve] as `grade`.
  final String grade;

  /// Whether [agentOrigin] names the Identity Agent at [origin]: the same
  /// scheme, host and path, ignoring case and a trailing slash, the way the
  /// core compares them. Use it to find, among the Identity Agents this device
  /// owns, the one to grant on; a code that names none of them gets no
  /// further.
  bool isFor(String origin) {
    String norm(String o) =>
        o.trim().replaceAll(RegExp(r'/+$'), '').toLowerCase();
    return agentOrigin.trim().isNotEmpty && norm(agentOrigin) == norm(origin);
  }
}

/// A machine already authorised, as the owner's device sees it.
class AnApprovedMachine {
  const AnApprovedMachine({
    required this.aid,
    required this.label,
    required this.grade,
    required this.live,
    this.expiresAt,
    this.whyNot = '',
    this.lastSeenAt,
    this.formSaid = '',
  });

  factory AnApprovedMachine.fromJson(Map<String, dynamic> m) => AnApprovedMachine(
        aid: (m['controller_aid'] ?? '').toString(),
        label: (m['label'] ?? '').toString(),
        grade: (m['grade'] ?? '').toString(),
        live: m['live'] == true,
        expiresAt: m['expires_at'] == null
            ? null
            : DateTime.tryParse(m['expires_at'].toString()),
        whyNot: (m['why_not'] ?? '').toString(),
        lastSeenAt: DateTime.tryParse((m['last_seen_at'] ?? '').toString()),
        formSaid: (m['form_said'] ?? '').toString(),
      );

  final String aid;
  final String label;
  final String grade;
  final bool live;
  final DateTime? expiresAt;

  /// Why it is no longer live, in words for the person. Empty while it is.
  final String whyNot;

  /// When it last asked the agent something, by the agent's clock, or null
  /// where that is not known. It says nothing of who was at it.
  final DateTime? lastSeenAt;

  /// `laptop` or `desktop` as it calls itself, or empty. Nobody checked it: it
  /// is for the picture beside the name, and nothing may be decided by it.
  final String formSaid;

  bool get theyAreKeepingIt => grade == 'enrolled';
}

class ApprovalRefused implements Exception {
  const ApprovalRefused(this.status, this.body);
  final int status;
  final String body;

  @override
  String toString() => 'the agent refused this ($status): $body';
}
