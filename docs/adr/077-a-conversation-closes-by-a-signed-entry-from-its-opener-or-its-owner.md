# ADR-077: A Conversation Closes by a Signed Entry From Its Opener or Its Owner, and Never for Being Quiet

**Status:** Proposed (2026-11-12)
**Date:** 2026-11-12
**Deciders:** to be decided; the kinds below become public wire once this ships, and third parties then check them
**Amends:** ADR-047 (it no longer says a conversation closes after 30 minutes with nothing said, or at a hard limit with an ask unanswered; a progress note no longer restarts an idle clock)
**Builds on:** ADR-047 (AI agents talk through the Identity Agent that holds them, including Amendment 3), ADR-067 (a person signs a salted fingerprint of their words), ADR-068 (a conversation's trail keeps who said what, never the words)
**Amended:** 2026-11-18 — Who may write close and limit is ADR-086's table: the opener may still close, only the owner raises a limit, and reopen is withdrawn (new work is a new conversation); a close says completed, failed or cancelled, and pause, resume and adopted are added (see ADR-086); 2026-12-13 — an owner the key log names signs a close, reopen or limit on their own device, reached by Ask action 9 (amendment below)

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

**Why.** Decision 1 lets the owner close any conversation by their own signed statement, and the 2026-11-14 amendment gives that to the holder of a self-owned Identity Agent. An Identity Agent whose key log names its owner (or whose owner was sealed at provisioning) has no way to take that owner's statement. The owner's identity, the one the log names, is an owner identity their own device minted for this Identity Agent, and its key is only on that device. A utility app speaks for a person by the identifier the person has at that utility app's asset, which is never the owner identity. A controller speaks as a signer and may not carry a person's statement. So the one party decision 1 names as able to stop a runaway conversation cannot reach the routes it would use.

This matters most when the opener cannot close. An AI agent's ask can stay unanswered for good: its run was cut off, or its body was paused, replaced or lost before it closed the conversation. Each unanswered ask keeps the parties' work open, and only a close ends it (decision 4).

**Decision.**

1. **Who.** An owner the Identity Agent's key log names, or the owner sealed at provisioning where the log names none, stands as `owner` for a person's statement of kind `close`, `reopen` or `limit`. The statement's `from` is that owner's identifier. Its `signer` is the non-transferable identifier of the key the Identity Agent obeys for that owner's signatures: the key a verified key log for the owner puts in force, or the sealed key where there is none. Unlike a request signed as the owner, an unverified contact record of the owner's key never answers here. A key that is not that key does not speak for the owner. An owner whose key state has no single key that meets its signing threshold is not supported by this amendment.

2. **What it does.** Nothing new. The entry records a person of standing `owner`, as the 2026-11-14 amendment's does, and does what decision 3 (or ADR-086's table, where adopted) lets the owner's entry do. This amendment changes who counts as the owner and how the owner's statement arrives. It does not widen what the owner may write.

3. **How the statement reaches the owner's device: Ask action 9, `sign_conversation_control`.** The Identity Agent that holds the conversation makes the Ask itself. It is the only asker of this action, because it is the only party that accepts the signature. The Ask is signed by the Identity Agent's own identity key in force, and its `signer_oobi` is `agent_oobi`. That way the owner's device knows the Ask, including its `parties`, is that Identity Agent's, and not a copy that whoever served it edited and signed again. The Ask carries:
   - `agent` and `agent_oobi`: the Identity Agent's identifier, and where its key log is served;
   - `statement`: the person's statement to sign, complete except for `time`;
   - `salt`: the salt of the statement's fingerprint, and `words`, only for a `limit`: the new limit. With them the device checks the fingerprint itself: of no words for a `close` or a `reopen`, and of the new limit for a `limit`;
   - `parties`: a one-line description of the conversation, for example who opened it and who owes an answer. It is the asker's own word and is not signed;
   - `nonce`, `dt` and `expiry`, as other Asks have them. The expiry is at most 10 minutes after `dt`.

   The Ask is served at a pointer the owner opens by scanning a code or following a link. Nobody reads out, types or compares a code, number or key to complete it. The person only decides, as with every Ask.

4. **What the owner's device checks before it shows anything.** It refuses the Ask unless every one of these holds:
   - the Ask was served from the host that serves `agent_oobi`;
   - the Ask is signed by the key that `agent`'s verified key log puts in force, so `signer_oobi` is `agent_oobi`;
   - the Ask has not expired;
   - `statement.agent` is `agent`;
   - `statement.from` is an owner identity this device minted, has not given up, knows no duplicity for, and whose log anchors the Identity Agent `agent` names;
   - `statement.signer` is the non-transferable identifier of that owner identity's key in force;
   - `statement.kind` is `close`, `reopen` or `limit`;
   - `to`, `in_reply_to`, `range_first`, `range_last` and `audience` are empty;
   - `statement.fingerprint` is the fingerprint, under the salt given, of no words for a `close` or a `reopen`, and of `words` for a `limit`, which parse as the limit that decision 1 allows;
   - the statement is well formed by `signed-fingerprint.md` once `time` is filled in.

   A device that holds no such owner identity offers nothing to sign, and says so in plain words. One that holds it but cannot use its key now (locked, or the key is elsewhere) says that instead.

5. **What the owner sees, and what is signed.** The device shows, built only from what it checked: the Identity Agent by its name in this device's records, or by its identifier when it has none; the conversation's identifier; what the statement does ("close this conversation, which ends every ask still unanswered in it", "take back the close" or "raise its turn limit to N"); and `parties`, shown as the asker's own word. Consent is asked every time. There is no automatic tier, and the approval is bound to the exact bytes of the Ask. On yes, the device sets `time` to its own clock and signs the statement (`IA-PERSON-MSG-V1`) with the owner identity's key. It then posts the statement as signed, the key, and the signature to the asker's callback at the host the Ask was served from. A no is posted too, as advice only: only a signature settles the request.

6. **What the Identity Agent checks when the answer comes.** Each Ask is settled once. The answer must arrive before the Ask's expiry, for an Ask this Identity Agent made and has not settled. The statement must be the one asked, field for field, except `time`. The statement must then pass every check a person's statement of that kind passes on the route for it (the 2026-11-14 amendment, decision 2). The author check uses the owner key of decision 1 above. The statement must be signed within the verifier's allowed clock skew, its fingerprint must match, and it must not have been used before. The statement is spent when it is accepted. It is handed over once, to whoever holds the secret given when the Ask was started, and that party makes the entry from it without checking it again. An answer that nobody collects before the Ask is forgotten is lost, and the owner is asked again. The entry is made exactly as for a statement carried on `POST /api/mcp/conversations/{cid}/close`, `/reopen` or `/limit`. A close then ends the asks under it as decision 4 says, and each party is told as for any close.

7. **Who may start one.** Only the owner, or a front end the owner authorised to act for this Identity Agent, may have the Identity Agent make this Ask. In the core, that means a request the gate admitted as the owner's, or one from a controller the owner granted. The add-on that offers the start puts it on a route that a grant which may only read conversations cannot reach. Starting one authorises nothing: only the owner's signature does. The restriction keeps anyone else from sending the owner a stream of requests to approve. An AI agent, a utility app, or a grant that may only read conversations cannot start one.

8. **A checker learns nothing new.** The entry is a person's statement of standing `owner`, which decision 3 already checks. The trail does not record how the statement reached the Identity Agent. Whether `from` was an owner, and whether its key was the owner's key in force, are the Identity Agent's word, as for the holder.

**What this does not cover.**
- An owner whose device is lost cannot sign. Recovering that owner's identity is the way back, and until then the conversation stays open.
- `parties` is the asker's word, and the owner may approve a close for a conversation they misread. The signed statement names the conversation's identifier and the Identity Agent, so the close cannot be moved to another conversation or another Identity Agent.
- An owner sealed at provisioning, for an Identity Agent whose log names no owner, is accepted by the Identity Agent. But the device signs only with an owner identity whose record says it anchors that Identity Agent. A device that keeps no such record for a sealed owner cannot answer yet. How such a device records the Identity Agent is left to a later change.
- Making the Ask needs the Identity Agent's own identity key on the machine it runs on. An Identity Agent that cannot sign as its identity there cannot ask its owner this way.
- Anyone who has seen the code can post a decline. A decline is advice only, and the Ask stays open for the owner's signature.
- A reason for the close is not part of the statement. A close carries no words (decision 3). Any reason the owner gives is the Identity Agent's own record, outside the trail.

**Consequences.**
- The action code registry gains action 9, `sign_conversation_control`, with the request fields above.
- The core gains the owner's side of the Ask (decisions 4 and 5) and the Identity Agent's side (decisions 3, 6 and 7). It also gains a roster that admits the owner's key, beside the holder's. An add-on that keeps conversations starts the Ask and collects the statement through the host, which holds it to decision 7.
- `signed-fingerprint.md`, the vectors and the independent checkers are unchanged.
