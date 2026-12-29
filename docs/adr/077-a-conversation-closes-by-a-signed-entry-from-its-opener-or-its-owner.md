# ADR-077: A Conversation Closes by a Signed Entry From Its Opener or Its Owner, and Never for Being Quiet

**Status:** Proposed (2026-11-12)
**Date:** 2026-11-12
**Deciders:** to be decided; the kinds below become public wire once this ships, and third parties then check them
**Amends:** ADR-047 (it no longer says a conversation closes after 30 minutes with nothing said, or at a hard limit with an ask unanswered; a progress note no longer restarts an idle clock)
**Builds on:** ADR-047 (AI agents talk through the Identity Agent that holds them, including Amendment 3), ADR-067 (a person signs a salted fingerprint of their words), ADR-068 (a conversation's trail keeps who said what, never the words)
**Amended:** 2026-11-18 — Who may write close and limit is ADR-086's table: the opener may still close, only the owner raises a limit, and reopen is withdrawn (new work is a new conversation); a close says completed, failed or cancelled, and pause, resume and adopted are added (see ADR-086); 2026-12-13 — an owner the key log names signs a close or a limit on their own device, reached only by Ask action 9 (amendment below)
**Amended:** 2026-12-28 — The Identity Agent closes the conversation it opened under a standing order with a countersigned entry and no other signature (ADR-096, proposed)

---

## Context

A conversation used to end by the clock: open for a while after its last entry, shut after that. Three weeks waiting on a person was therefore a closed conversation, and the end of one left no mark in the signed trail: nobody checking a trail could tell a conversation that ended from one that went quiet.

## Decision

1. **A conversation is closed only by an entry in its chain.** Nothing closes one for being quiet. Three entry kinds are added beside ask, reply, receipt, failure and progress:
   - `close`: the one who opened the conversation says the work is done. The organisation's owner may also close any conversation, by their own signed statement; the entry names the owner, so a trail shows an owner overriding the opener.
   - `reopen`: the opener undoes a close. Only the opener does.
   - `limit`: the opener raises the number of turns the conversation may hold. The words are the new limit in decimal digits; it is above 40 and no higher than 400.
2. **Who signs.** An AI agent opener signs as its body signs an ask: a statement of kind `close`, `reopen` or `limit` that addresses nobody (`to` empty) and acts on no message (`in_reply_to` empty). A person signs a statement of kind `close`, `reopen` or `limit` (`limit` is new in `signed-fingerprint.md`), with no recipient. Each is countersigned and chained like any entry.
   An app carries a person's statement of these kinds on `POST /api/mcp/conversations/{cid}/close`, `/reopen` and `/limit`, as it carries their words on the talk route: the core admits it only for the kind the route is for, over that conversation, to nobody, with no words (a limit's words are the new limit).
3. **What a checker verifies.** A close is by the opener or by an owner's statement (standing `owner`); a reopen and a limit are by the opener; a close needs the conversation open and a reopen needs it closed; a close and a reopen carry no words; a limit's words parse and are within the bounds above; and no ask is recorded while the conversation is closed. An answer to an ask made before the close is kept after it and does not reopen the conversation.
4. **Asks left unanswered end.** When a close finds an ask still unanswered, the Identity Agent writes an `outcome` entry of state `closed-unanswered` for it, addressed to the AI agent that owed the answer, once per ask, after the close. A checker refuses one for an ask that was answered, one before any close, and a second for the same ask. An answer that still comes is kept, and the conversation stays closed.
5. **An ask whose body was lost ends too.** When the body holding an unanswered ask is lost, revoked or archived, nothing will answer it. The Identity Agent writes an `outcome` of state `body-lost`, with a reason, addressed to the one who asked, once per ask, in a conversation still open (after a close, `closed-unanswered` already ends it). That the body was lost is the Identity Agent's word, and a checker says so.
6. **No turn.** These entries take no turn and no message id of their own beyond the chain's.

## What stays the Identity Agent's word

That the owner's statement is from someone with standing `owner`, and whether a limit raise took the running limit up (the checker does not count turns), are the Identity Agent's, not shown by the record.

## Consequences

- `agentmessage` gains `KindClose`, `KindReopen`, `KindLimit`, `PersonKindLimit`, the limit bounds and `ParseTurnLimit`; `conversationbundle` checks the rules in 3.
- The published vectors (`message-vectors.json`, `signed-fingerprint-vectors.json`), the schema and both independent checkers carry the new kinds.
- A reader that knows only the earlier kinds refuses a statement of a new kind, as it refuses any kind it does not know.

## Amendment (2026-11-14): the holder of a self-owned Identity Agent is its owner, and a person who stands

**Why.** The decisions above name the owner as someone other than the Identity Agent: the one its own inception event names, or the one sealed at provisioning. An Identity Agent on a person's own device names neither; its owner authority is its own identity (`ownerAuthority`'s last resort), so no one passed "standing `owner`" and nobody could close a conversation an AI agent of a contact had opened (ADR-080).

**Decision.**
1. An Identity Agent is **self-owned** when its owner authority is its own identity: no owner named in its inception event, none sealed, and no active signer on a roster. Its **holder** is that identity, and stands as `owner` for as long as it is self-owned. An Identity Agent with an owner of its own, or with a signer, is never self-owned, so the identity itself is never a person there.
2. The holder signs a person's statement of kind `close`, `reopen` or `limit` with the identity's current key, the statement's `from` the identity's identifier and its `signer` the non-transferable identifier of that key. The request that carries it must also be the owner's: signed as the owner and admitted by the gate, or made by the owner's own app on this computer (the local owner secret). It goes only to the `/close`, `/reopen` and `/limit` routes: the holder's key does not sign words to an AI agent by this means.
3. The entry records the holder as a person of standing `owner`, so the check in decision 3 above (a close by the opener or by a person of standing `owner`) is met with nothing new for a checker to learn. That the key is the identity's current key is the Identity Agent's word, as the owner's standing is.

**Not decided here.** How a front end offers the close, reopen and limit to the holder is the front end's own work; the routes and the signed statement above are what it builds on. ADR-080 decision 9 says a conversation another Identity Agent's AI agent opened stays open on a self-owned Identity Agent until this decision gives the holder a way to close it; this amendment is that way.


## Amendment (2026-12-13): an owner the key log names signs on their own device, through an Ask

**Why.** Decision 1 lets the owner close any conversation by their own signed statement, and the 2026-11-14 amendment gives that to the holder of a self-owned Identity Agent. An Identity Agent whose key log names its owner has no way to take that owner's statement. The owner's identity, the one the log names, is an owner identity their own device minted for this Identity Agent, and its key is only on that device. A utility app speaks for a person by the identifier the person has at that utility app's asset, which is never the owner identity. A controller speaks as a signer and may not carry a person's statement. So the one party decision 1 names as able to stop a runaway conversation cannot reach the routes it would use.

This matters most when the opener cannot close. An AI agent's ask can stay unanswered for good: its run was cut off, or its body was paused, replaced or lost before it closed the conversation. Each unanswered ask keeps the parties' work open, and only a close ends it (decision 4).

**Decision.**

1. **Who.** An owner the Identity Agent's key log names, or the owner sealed at provisioning where the log names none, stands as `owner` for a person's statement of kind `close` or `limit` that reaches the Identity Agent as decision 6 says. Where the log names more than one owner, the owner is named by identifier and must be one the log names. The statement's `from` is that owner's identifier. Its `signer` is the non-transferable identifier of the key the Identity Agent obeys for that owner: the key a verified key log for the owner puts in force, moving only forward from any key sealed for them, or the sealed key where there is no such log. A key from an unverified contact record never answers here, though a request signed as the owner may still fall back to one. A key that is not that key does not speak for the owner. An owner whose key state has no single key that meets its signing threshold is not supported.

2. **Only through the Ask.** An owner's statement admitted by this amendment is accepted only as the answer to an open Ask of action 9 that this Identity Agent made (decisions 3 and 6). It is never accepted on `POST /api/mcp/conversations/{cid}/close` or `/limit`, whoever carries it. Those routes keep the persons they had.

3. **What it does.** Nothing new. The entry records a person of standing `owner`, as the 2026-11-14 amendment's does, and does what decision 3 lets the owner's entry do. Reopen is not offered: ADR-086 withdraws it, and a close an owner signs here is not taken back. While ADR-086 is not adopted, a close carries no words and a limit is decision 1's turn limit. Once it is adopted, the owner's close says `cancelled` and a limit is set in ADR-086's budgets, by a new version of this action. Pause and resume are left to ADR-086. This amendment changes who counts as the owner and how the owner's statement arrives, and does not widen what the owner may write.

4. **How the statement reaches the owner's device: Ask action 9, `sign_conversation_control`.** The Identity Agent that holds the conversation makes the Ask itself. It is the only asker of this action, because it is the only party that accepts the signature. The Ask is signed by the Identity Agent's own identity key in force, and its `signer_oobi` is `agent_oobi`. That way the owner's device knows the Ask, including its `parties`, is that Identity Agent's, and not a copy that whoever served it edited and signed again. The Ask carries:
   - `agent` and `agent_oobi`: the Identity Agent's identifier, and where its key log is served;
   - `statement`: the person's statement to sign, complete except for `time` and `fingerprint`;
   - `words`, only for a `limit`: the new limit;
   - `parties`: a one-line description of the conversation, for example who opened it and who owes an answer. It is the Identity Agent's own description, signed with the Ask but not part of the statement;
   - `nonce`, `dt` and `expiry`, as other Asks have them. The expiry is at most 10 minutes after `dt`.

   The Ask carries no salt. The owner's device makes it fresh, as the signer of a person's statement always does (`signed-fingerprint.md`).

   The Ask is served at a pointer the owner opens by scanning a code or following a link, on the device that holds the owner identity. A computer that shows the code is not that device, and the owner scans it with their phone. Nobody reads out, types or compares a code, number or key to complete it. The person only decides, as with every Ask.

5. **What the owner's device checks before it shows anything.** It refuses the Ask unless every one of these holds:
   - `agent_oobi` is the address the Ask was served under, path included, followed by `/public/oobi/` and `agent`;
   - `signer_oobi` is `agent_oobi`, and the Ask's signature checks against the key that `agent`'s verified key log puts in force;
   - the Ask has not expired;
   - `statement.agent` is `agent`, and `statement.nonce` is `nonce`;
   - `statement.from` is an owner identity this device minted, has not given up, knows no duplicity for, and whose log anchors the Identity Agent `agent` names;
   - `statement.signer` is the non-transferable identifier of that owner identity's key in force;
   - `statement.kind` is `close` or `limit`;
   - `to`, `in_reply_to`, `range_first`, `range_last`, `audience` and `fingerprint` are empty;
   - a `close` carries no `words`, and a `limit`'s `words` parse as the limit decision 1 allows;
   - the statement is well formed by `signed-fingerprint.md` once its device fills `fingerprint` and `time`.

   A device that holds no such owner identity offers nothing to sign, and says so in plain words. One that holds it but cannot use its key now says that instead.

6. **What the owner sees, and what is signed.** The device shows, built only from what it checked: the Identity Agent by its name in this device's records, or by its identifier when it has none; what the statement does ("close this conversation, which ends every ask still unanswered in it", or "set its turn limit to N"); `parties`, as the Identity Agent's description; and the conversation's identifier, as a reference only, which nobody is asked to check. Consent is asked every time. There is no automatic tier, and the approval is bound to the exact bytes of the Ask. On yes, the device makes a fresh salt, sets `fingerprint` (of no words for a `close`, of `words` for a `limit`) and `time` to its own clock, and signs the statement (`IA-PERSON-MSG-V1`) with the owner identity's key. It then posts the statement as signed, the salt, the key and the signature to the callback at the host the Ask was served from. A no is posted too, as advice only.

7. **What the Identity Agent checks when the answer comes.** The answer must arrive before the Ask's expiry, for an Ask this Identity Agent made and has not settled. The statement must be the one asked, field for field, except `time` and `fingerprint`. The fingerprint must be of the words asked under the salt returned. The author check uses the owner key of decision 1. The statement must be signed within the verifier's allowed clock skew, and it must not have been used before. Only an answer that passes all of these settles the Ask. A refused answer or a no leaves it open until it expires.

   The statement is spent when it is accepted. It is handed over once, to whoever holds the secret given when the Ask was started, and that party makes the entry from it without checking it again. An answer that nobody collects before the Ask is forgotten is lost, and the owner is asked again. The entry is made exactly as for a person's statement carried on `POST /api/mcp/conversations/{cid}/close` or `/limit`. A close then ends the asks under it as decision 4 says, and each party is told as for any close.

8. **Who may start one.** Only the owner, or a controller the owner granted, may have the Identity Agent make this Ask. In the core, that means a request the gate admitted as the owner's, or one from a controller. A controller's grant has no read-only form. A utility app's grant, an AI agent's body and any scoped caller are refused in the core itself. Starting one authorises nothing: only the owner's signature does. The restriction keeps anyone else from sending the owner a stream of requests to approve.

9. **A checker learns nothing new.** The entry is a person's statement of standing `owner`, which decision 3 already checks. The trail does not record how the statement reached the Identity Agent. Whether `from` was an owner, and whether its key was the owner's key in force, are the Identity Agent's word, as for the holder.

**What this does not cover.**
- An owner whose device is lost cannot sign. Recovering that owner's identity is the way back, and until then the conversation stays open.
- An owner the log names but whose identity this device did not mint for the Identity Agent, such as a person's own identity named directly, cannot answer this Ask. Only an owner identity the device minted and anchored is offered.
- An owner sealed at provisioning, for an Identity Agent whose log names no owner, is accepted by the Identity Agent. But the device signs only with an owner identity whose record says it anchors that Identity Agent. A device that keeps no such record for a sealed owner cannot answer yet.
- The Identity Agent checks the owner's key against the owner's log as it last verified it. The answer does not carry the owner's log. So after a rotation it has not yet seen, the owner's new key is refused and the retired key is still accepted, until it holds the newer log.
- An owner whose signing threshold needs more than one key is not supported.
- Making the Ask needs the Identity Agent's own identity key on the machine it runs on. An Identity Agent that cannot sign as its identity there cannot ask its owner this way.
- Pause and resume, and the forms ADR-086 gives a close and a limit, wait for ADR-086 and a new version of this action.
- `parties` is the Identity Agent's description, and the owner may approve a close for a conversation they misread. The signed statement names the conversation's identifier and the Identity Agent, so the close cannot be moved to another conversation or another Identity Agent.
- Anyone who has seen the code can post a decline. A decline is advice only, and the Ask stays open for the owner's signature.
- A reason for the close is not part of the statement. Any reason the owner gives is the Identity Agent's own record, outside the trail.

**Consequences.**
- The action code registry gains action 9, `sign_conversation_control`, with the request fields above.
- The core gains the owner's side of the Ask (decisions 5 and 6) and the Identity Agent's side (decisions 4, 7 and 8). It also gains a roster that admits the owner's key, used only for the answer to this Ask. An add-on that keeps conversations starts the Ask and collects the statement through the host, which holds it to decision 8.
- `signed-fingerprint.md`, the vectors and the independent checkers are unchanged.
