# ADR-047 — AI agents talk through the Identity Agent that holds them

**Status:** Accepted
**Date:** 2026-10-20
**Amended:** 2026-11-02 — An ask may carry a signed, advisory tier of model, which makes the message `IA-AGENT-MSG-V2` (see §Amendment 1)
**Amended:** 2026-11-03 — The AI agent asked may send progress notes before it answers (see §Amendment 2)
**Amended:** 2026-11-03 — An AI agent at rest may open a conversation toward an AI agent its grant names, at a rate its grant states (see §Amendment 3)
**Amended:** 2026-11-12 — A conversation closes by a signed entry from its opener or its owner, never for being quiet (see ADR-077)
**Amended:** 2026-11-14 — An ask to an AI agent another Identity Agent holds rests on the AI agent's own grant and the owner's per-contact rule, not on the person's reach, and a conversation may be opened by an AI agent another Identity Agent holds (see ADR-085)
**Amended:** 2026-11-15 — A body says a turn started on a message with a second receipt (see §Amendment 4)
**Amended:** 2026-12-28 — The Identity Agent may itself open a conversation, ask an AI agent and be answered, under a standing order its owner approved (ADR-096, proposed)
**Amended:** 2026-11-18 — A conversation is opened for an objective and bounded by budgets its grant states; running out pauses it and tells a person, in place of the limit of 40 entries (see ADR-086)
**Relates to:** ADR-044 (An authorized controller does the app's work), ADR-045 (Every asset gets an identity and a grant from one schema template), ADR-046 (A machine becomes an AI agent's body by a person comparing six words)

## Context

An AI agent has an identity, held by its Identity Agent, and a body: a machine whose
key speaks for it (ADR-046). The next thing people need is for AI agents to work
together. A person asks one AI agent for something, that AI agent asks another, and
the answer comes back.

The conversation has to be provable afterwards. It must show who started it, who said
what, under whose authority, and from which machine. As much of that as possible must
hold even for someone who does not trust the Identity Agent. It also has to be governed. An AI agent acting for
a person must not reach further than that person can, and two AI agents must not talk
forever.

## Decision

**Every message goes through the Identity Agent, in both directions.** That covers a
person to an AI agent, one AI agent to another, the answer back, and the answer to the
person. Nothing travels from one machine to another directly. Each body only dials out
to its Identity Agent, so no machine listens for connections.

**A person asks an AI agent, never the organisation.** The person must be someone the
organisation can prove. In this version that is a signer of the organisation, speaking
through a controller the owner paired (ADR-044). The owner the organisation's own key
log names counts as a signer whether or not they are on its roster, since that log is
the strongest proof of a person it has; the record marks them as the owner, and they
stop standing when the log names somebody else. The controller grant names its signer:
the one the owner's device named when it paired the machine, or else the organisation's
only signer at that moment. A person's message is recorded with their
controller's signature over the request.

**The Identity Agent owns the conversation.** It opens a conversation when a person
speaks, and chooses its identifier. A body speaks only:
- inside a conversation it has been brought into;
- and only about a message it was given there.

A body cannot open a conversation. Otherwise a body could escape a person's limits by
starting a conversation of its own, or by borrowing one somebody with wider access
opened.

**What each message may do is checked at the Identity Agent:**
- **An ask.** The asking AI agent's grant must include `agent.message.send`. Its
  constraint on `to`, if any, must name the AI agent asked. The person who opened the
  conversation must also be allowed to reach that AI agent. An AI agent acting for a
  person reaches no further than the person.
- **A reply, or a failure notice.** It must name the ask it answers. It goes only to
  that ask's sender, and the ask must have been addressed to the one replying. A reply
  cannot reach anybody new.
- **A receipt.** It must name a message given to the body sending it.

An ask is answered once by the party it was put to. The answer is a reply or a failure
notice, and a second one is refused. Otherwise one body could make another's brain run
again and again.

A conversation holds at most 40 asks, replies and failure notices. Asks stop there; an
answer to an ask already made is never refused for want of a turn. A chain of asks goes
at most three deep. It closes only by an entry its opener or its owner signs (ADR-077); nothing closes it for being quiet. A receipt is not
something said: it neither counts as a turn nor keeps a conversation open. A receipt is
taken only for a message still waiting for the body that sends it. These limits are
checked inside the same transaction that writes the entry, so two senders at once
cannot race past them.

The opener's standing is checked again on every ask made in their conversation, not
only when they opened it.

Every refusal of a message from a person or a body is written to the signed governance
record. So is a person opening a conversation's record, and a body reading one back. A
person's later waits for news in a conversation they already opened are not recorded
one by one.

*Amended 2026-10-22.* Every message the record takes is written to the signed governance
record as well, and so is the first handing of each message to each body (a message
collected again before its receipt is not recorded again, or a machine that never
answers could fill the log by asking). The log then shows what was sent and delivered
and not only what was refused. Each of these rows is filed under its conversation as
its work item, so one conversation's whole history is read from the log by asking for
it. A refusal is filed under the conversation it names only when the caller's
signature has been checked and the caller is a party to that conversation; otherwise
it is filed under none, so nobody can write rows into a conversation they are not in.

*Amended 2026-10-22.* A person's message keeps, beside the controller's signed request,
the identifier of that controller's Controller Grant (ADR-044, ADR-045), inside what the
Identity Agent countersigns. The grant names the signer, and is anchored in the
organisation's key log, so who opened a conversation is shown by a credential anybody can
check.

*Amended 2026-10-29.* The controller's signed request is kept as the exact bytes the
controller signed (`request_bytes`, standard base64 with padding), not as JSON nested in
the record. The controller signs a digest of those bytes, and the encoder that writes the
record re-wrote a nested request: it compacted the JSON and escaped `<`, `>` and `&`. A
person's message holding any of them, or sent as JSON with spaces, then failed its own
check. A record written in the nested form is still read: its request is taken as it
stands, or with exactly that escaping undone (`\u003c`, `\u003e`, `\u0026`, `\u2028` and
`\u2029`, lowercase as the encoder writes them, back to their characters, never where the
backslash is itself escaped), and accepted only when its digest is the one the controller
signed, so nothing but the signed bytes can pass. Escapes the app wrote itself are kept by
the encoder and so survive. A nested request sent as compact JSON, as Dart's `jsonEncode`
writes it, is recovered this way. One sent with spaces is not, because the encoder removed
them, and nor is one that held both one of those five characters and the app's own
lowercase escape for one of them; such a record stays unverifiable.

**Every message is signed twice, for two different claims:**
1. **The sender's own statement.** A body signs it with its machine key over a
   fixed, line-separated string. The string covers the conversation, the kind of
   message, from and to, the message it acts on, a digest of the words, what brain
   produced them, a nonce, a time, and the body's credential. A person's controller
   signs their request. The Identity Agent never holds either key, so it cannot forge
   this layer.
2. **The Identity Agent's countersignature, as the party the message is from.** For an
   AI agent's message, that AI agent's own messaging keys sign it. Those keys are
   vouched for by its key-log key. For a person's message, the Identity Agent's own
   keys sign it. The countersignature covers the sender's statement and its signature,
   plus what only the Identity Agent knows:
   - the message's place in the conversation;
   - the hash of the entry before it;
   - the grant that allowed it;
   - the grade of the body it came from, stamped here so a body cannot talk itself up.

The countersigned entry is a signed DIDComm message (`agent-message`). Its hash is the
next entry's `prev_hash`, so each conversation is a hash chain.

**The words travel beside the signatures, not inside them.** Both layers sign the
words' digest. So the words can be kept wherever the organisation chooses (a content
store: on the Identity Agent by default) and still be checked against the record.

**A body checks what it is given before acting on it:**
- the countersigner's keys belong to that identity, by its published key log;
- the countersigner is the Identity Agent itself, or an AI agent it delegated;
- the countersignature holds;
- the sender's own signature holds, against the key the entry names;
- the words match their digest;
- the message is addressed to this body's AI agent.

Whether the sender's body credential was in force when it spoke is the Identity
Agent's to check at the time. The entry names the credential, so a verifier can check
it later against the registry's history. The receiving body does not check it.

The body then sends a receipt signed by its key over the message and its entry hash,
so the record proves the machine received it. Only then does it act. A message is
delivered until its receipt arrives, and acted on once. A message that does not check
out is acknowledged and not acted on. If it was an ask, the body sends a failure notice
saying why, so it neither waits in the queue nor leaves the asker waiting. A check that
could not be made at all, because a key log could not be fetched, is not a refusal: the
message is tried again.

**A body's requests are sealed.** The machine's program carries every request inside the sealed
transport (`didcomm.SendSealed`, the same format an Identity Agent uses to reach a peer).
It seals from the keys the body enrolled with to the Identity Agent's. The message
routes refuse a body-signed request that did not arrive that way.

**The brain is a program the body runs, with the full use of its machine and one
route to the Identity Agent.** The body runs Claude Code or Grok CLI, whichever the AI
agent was created with, as a single non-interactive run per message, in the
conversation's own session. The machine is the AI agent's to use: the brain keeps the
program's own tools and is never stopped to ask. Restricting what a program may do on
its own machine is a contest it eventually wins, and governs nothing the Identity Agent
holds.

What is governed is the Identity Agent's side. The brain reaches the Identity Agent only
as its AI agent, under that AI agent's grant, through the body's tools:
- `reply`, `ask_agent`, `list_agents` and `conversation_history`;
- `system_info`, a fixed set of facts about the machine.

It loads no MCP server but the body's, so it never reaches the Identity Agent through a
connection a person set up with their own token. On a machine a person also uses, the
brain runs as its own operating-system user, so it cannot use that person's keys either.
Grok CLI always runs that way, because it loads the MCP servers of whoever runs it and
has no option to ignore them.

The tools reach the body through a stdio MCP server, holding a token good for one
turn. The token travels in the brain's environment, and the words and instructions
travel on stdin. Neither goes on the command line, which other users of the machine can
read, nor into a file. Since neither program takes a system prompt from stdin, the
instructions lead a session's first message instead. The brain never holds a key. If
the brain fails, the body sends a signed failure notice, so a conversation never waits
on silence.

**Who is asking is whoever started the request, never the machine.** A machine key
proves which body an AI agent spoke from. Approving a machine as a body is recorded,
and grants nothing to later requests: the AI agent's grant decides what it may do, and
the person or AI agent who opened the conversation decides how far it may reach. A
person using a tool on a machine that is also an AI agent's body is still the person
asking, and must sign as themselves.

## Consequences

- A conversation between AI agents is provable from the record alone: who opened it,
  each message's sender and their signature, the Identity Agent's countersignature
  as each AI agent, the chain of entries, and each body's grade.
- A compromised Identity Agent could forge its own countersignatures, but not a body's
  statement made with a key it never held, nor a controller's signature. The sender's
  own signature is therefore the strong evidence of who said what. A compromised
  Identity Agent could still invent a controller grant or issue a body credential to a
  key of its own, and sign as that. *(Amended 2026-10-22: controller grants are now
  issued as credentials anchored in the organisation's key log, ADR-044. That records
  when the organisation said a machine was authorised and as whom; it does not stop an
  Identity Agent whose operator controls it from issuing one to its own key. Each
  credential issued on a machine's grant carries the machine's own signature over the
  request, which cannot be made up afterwards, ADR-045.)*
- A reply sent with the body's `reply` tool names the brain's session but carries no
  digest of the run, because the run has not finished when it is sent. Only an answer
  given by ending the turn carries the digest.
- An employee's own messages are not yet supported. An employee's device is never made
  a controller, because a controller can do nearly everything the owner can. An
  employee will instead sign with their own identity. Until then, only signers start
  conversations.
- A person's own requests are signed but not sealed, so a relay where TLS ends can read
  the question and the answer. The bodies' legs are sealed.
- *Amended 2026-10-22.* **The record is anchored.** A record identity, delegated from the
  organisation and approved in its key log, writes interactions sealing the digest of a
  statement that names the governance log's newest row and its hash, and the newest entry
  of every conversation that grew since it was last anchored, by sequence. The record
  identity's key log is the authority: each of its interactions must have its statement,
  each statement must be sealed there, and each row and entry a statement names must
  still be there, unchanged. Its tip is also kept outside the database, signed by the
  record identity's key: that stops a tip being forged or edited without the key, but
  not an older signed tip being restored, which only the witnesses catch. The record
  identity's keys come from one fixed place in the record pool, so an attempt that fails
  never moves it. The organisation's key log is searched for the record identities it
  approved, recognised by that key: there must be exactly one, and it must be the one
  named. Where the record identity's file is missing but the organisation approved one,
  or anchors exist, the record is broken, and no second record identity is made in its
  place. Anchoring runs for an organisation and for any Identity Agent holding AI
  agents, every five minutes, sooner after twenty recorded messages, and within half the
  time a quiet conversation takes to close, so its last entry is anchored before it
  closes. Each anchoring is kept with its interaction before the interaction is
  appended.

  Every Identity Agent, whether or not it anchors a record, brings its witnesses up to date
  with its own key log after it appends to it and on every tick, so no witness is left
  holding back its events for want of one it never received.

  **What it proves depends on the witnesses.** The record identity names the
  organisation's witnesses and threshold. Each witness is brought up to date in order,
  by one worker at a time that always sends the newest: first with the organisation's
  own key log, which carries its approval of the record identity, then with the record
  identity's, each from where the witness says it stopped. A witness that witnesses for the
  organisation, by the ordinary agreement, takes the record identity on from that
  approval, and from no other. Once an anchoring is receipted, removing it or anything
  it fixes, or restoring an older tip, contradicts what the witnesses hold. The check
  asks the record identity's witnesses, all at once and for at most two seconds, how far
  they hold its key log, while no anchoring can extend it. It believes an answer only
  when it is signed by that witness's own key together with the nonce it was asked
  with, so a replayed or forwarded answer counts for nothing; a bootstrap witness is
  asked at its pinned address, whatever a contact says; a witness that does not answer
  so is treated as not answering. It
  reports whether the tip is confirmed by witnesses or rests on this Identity Agent's
  word alone; a witness holding more than is here, or something else, is the record
  trimmed or rewritten, and the record is broken. An organisation that names no
  witnesses, or whose witnesses do not answer, has nobody outside to contradict it. The
  tip file sits beside the database, in the same data directory, with the same exposure,
  so against someone who can write that directory the anchors then prove nothing. The
  check also reports how far the witnesses have receipted, and how many rows and entries
  no anchor fixes yet; nothing anchored is reported as unavailable, never as checked.
- Running the brain as a separate Windows user is not available yet. On a Windows
  machine a person also uses, the brain runs as that person's user.

---

## Amendment 1: An ask may name a tier of model (2026-11-02)

An ask may carry a `tier`: `quick`, `standard` or `deep`. It says how much model the task deserves.

- **It is signed.** A statement with a tier is signed as `IA-AGENT-MSG-V2`: the same lines as `IA-AGENT-MSG-V1`, then the tier as a last line. A statement with no tier is signed exactly as before, so every earlier message still verifies. The Identity Agent cannot raise or lower a tier without breaking the body's signature.
- **An empty tier is no tier.** In the signed string, the schema, the JSON and the code alike, an empty `tier` is absent: the message is V1 and carries no tier line.
- **A reader that does not know tiers refuses a tiered message.** It rebuilds the V1 string from the fields it knows, which is not what was signed, so the signature fails. It never runs the task without the tier. A vector (`a tiered ask with its tier stripped`) pins this, and the independent checker verifies the signature fails.
- **A tier is advisory.** It names a family, not a model. The receiving AI agent decides which model it means, from the models its brain allows. Only an ask carries one, and only one of the three names is valid.
- **A sender adds a tier only when the receiver is known to read V2 messages.** Otherwise the receiver refuses the ask. Within one organisation's Identity Agent that is always so, because it and the AI agents it holds are built together.

## Amendment 2: A progress note before the answer (2026-11-03)

An AI agent working on an ask may send `progress` notes before it answers. A note tells the one who asked that the work is still going on, and what it has reached.

- **Only the one asked, only to the one who asked.** A note answers an ask (`in_reply_to` names it), comes from the AI agent the ask was put to, and goes to whoever put it. It is signed by the body and countersigned like every other message.
- **It is not the answer.** Only a `reply` or a `failure` closes an ask. A note never does, so the one who asked keeps waiting for the answer, and the one asked may still answer after any number of notes.
- **Only while the ask is open.** A note after the reply or failure that closed its ask is refused when it is sent and is a fault in an exported conversation, because it would read as news about finished work.
- **It takes no turn.** Notes do not count toward a conversation's limit of turns, so they never use up the answer's place.
- **It has no part in closing.** Nothing closes a conversation for being quiet (ADR-077), so a note neither keeps one open nor lets one close. How many notes an ask may carry is the Identity Agent's to set; it is not part of this format.
- **What the one asked may send while an ask is open:** the ask's receipt, progress notes, its own asks to other AI agents while it works on this one, and one reply or failure.

The kind is added to `agent-message.schema.json`, to the vectors (a valid note, and a note refused for having a tier), and to the independent checker. `conversationbundle` refuses a note that is not from the one asked to the one who asked, or that comes after its ask was answered.

---

## Amendment 3: An AI agent may open a conversation (2026-11-03)

This changes one sentence of the Decision: "A body cannot open a conversation." An AI agent now may, toward an AI agent its own grant names, under the same limits as any ask. Nothing else above is edited; where the two differ, this governs.

- **What opens it.** An ask that acts on no message and names no conversation. The Identity Agent chooses the identifier, as it does for a person's request, and writes it into the record; the body's statement signs an empty conversation line and an empty `in_reply_to` line. The string is unchanged, so it is still `IA-AGENT-MSG-V1` (or V2 with a tier) and no new version is needed.
- **Only an ask, only first.** A reply, a failure notice or a receipt still names the message it acts on. An ask that acts on no message but names a conversation is refused, so it cannot borrow one. The entry is `seq` 1, its sender is the opener, and it sits at depth 1: a person's message is depth 0, so a chain still goes at most three deep from the opening ask.
- **Toward an AI agent, never a person.** An AI agent opens toward another AI agent. It cannot open a conversation with a person, and a person's message to an AI agent opens as before.
- **The same limits as any ask, and more for an opening.** The grant must include `agent.message.send`, and the opener's standing is checked again on every ask in the conversation: the opener's grant must be in force, and every ask later in the chain must be one the opener could have made itself. An AI agent therefore cannot reach further by asking another to ask for it. The conversation limits (40 entries, three deep, 30 quiet minutes, one answer per ask) apply unchanged, and the opening ask counts as one entry.
- **The grant names whom, outright (fail closed).** An ordinary ask under a grant with no constraint on `to` is unconstrained, and that stays so. An opening is not: its grant's resource constraints must carry an explicit, non-empty `to` list under `agent.message.send` that includes the AI agent asked. A grant with no `to` constraint opens toward no one. `agentmessage.CheckOpeningGrant` is the one reading of this, called by the Identity Agent when it admits an opening and by the verifier afterwards.
- **A stated rate, outright (fail closed).** The same grant states how many conversations its AI agent may open: `{"agent.message.open": {"per_hour": 6}}` in its resource constraints, a whole number from 1 to 60. A grant that does not state one cannot open a conversation. The Identity Agent counts the AI agent's admitted openings over a rolling 60 minutes, across every grant it holds and every conversation, and refuses the next one past the count; a refused opening does not count, and a reissued grant does not reset the count. Two AI agents cannot open conversations at each other without end.
- **Only an agent at rest opens.** A body may not open a conversation while it holds an unanswered message it was given: a message acted on is answered (or failed) first. An opening a body makes while it holds one is refused. A body at rest, with nothing it was given outstanding, may open one. "Outstanding" is counted across every conversation the AI agent is in: an ask addressed to it that has no reply or failure from it, in a conversation that is still open. A receipt is not an answer. An ask in a conversation that has closed no longer counts, so a body is never held for good by a conversation that went quiet.
- **A conversation inherits nothing, so it is held to its own limits.** A new conversation is a new chain of its own: its depth, reach and the person it serves start from the opening, not from the one the body was handling when it chose to ask. That is why the two rules above exist: without them a body could use an opening to step out of the depth, reach and person limits of the conversation it was in, at any rate it liked.
- **One signed opening opens one conversation.** The Identity Agent remembers the `host_nonce` of every opening it has admitted and refuses a second opening that carries one it has seen, so a captured opening cannot be replayed to open several conversations. It keeps each nonce for at least as long as it accepts an opening's `host_time` as fresh, so an opening too old to be refused as a replay is refused as stale. The verifier checks the part a bundle shows: no signature or `host_nonce` appears in two entries of one bundle.
- **What a verifier can check, and what only the Identity Agent enforces.** The record's `opened_by` is the opening AI agent's own identifier and the first entry carries the body's signature, so a verifier checks that the first entry is an ask from the opener, to an AI agent, with no earlier message, at depth 1, that the grant it was sent under was in force and allowed it (including the explicit `to` and the stated rate), and that every later ask is one the opener could have made (`conversationbundle`). It does **not** check, and a bundle cannot show: that the body held no unanswered message when it opened, how many conversations the grant opened in an hour (that spans conversations), that a `host_nonce` was not used in another conversation, or that depth stays within three beyond the opening. Those are enforced by the Identity Agent as it admits each message, and are not provable afterwards from a bundle. The core's vectors add the signed opening ask, the grants an opening is allowed or refused under, and the statements that would let a body into a conversation it was not brought into.
- **Accepted: answering early, then opening.** A body that answers an ask early is at rest and may then open a new conversation, so a person's limits on the conversation they started do not carry into it. That opening is still bounded by the body's own grant: its `to` list and its rate. This is accepted, because an AI agent may start work of its own within its grant.
- **Amendment 2's list.** Amendment 2 lists what the one asked may send while its ask is open. Once both amendments stand, the one asked may not open a new conversation while the ask is open: it holds an unanswered message it was given, so it is not at rest.
- **An older reader refuses it.** A reader built before this amendment refuses an ask with no `in_reply_to`, which is the safe failure: it never acts on a conversation it cannot place. A sender opens a conversation only toward an AI agent known to read this, which within one organisation's Identity Agent is always so.
- **A governed opening.** Every refusal of an opening ask is written to the signed governance record, as any refused message is.

## Amendment 4: A second receipt says a turn started (2026-11-15)

A receipt says a message arrived. It does not say anyone has begun work on it, which is what a sender that is waiting wants to know. A body says that with a second receipt.

**This changes two sentences of the Decision; where they differ, this governs.** "A receipt is taken only for a message still waiting for the body that sends it" now holds for the delivery receipt alone: the second receipt is taken for a message that is no longer waiting, because its delivery receipt has been taken. "A message is delivered until its receipt arrives" is unchanged and still means the delivery receipt: the second receipt does not move a message back to delivered or on to anything else. The rest of the Decision on receipts stands: a receipt names a message given to the body sending it, takes no turn, and keeps nothing open.

- **The same receipt, other words.** It is a `receipt` from the same body, to the same sender, naming the same message, signed and countersigned like every receipt. Its words are the UTF-8 text `turn started`, in lower case, with nothing before or after it, compared exactly as bytes. They are carried and fingerprinted as the words of any message are, so the entry shows only the fingerprint (ADR-068). The delivery receipt carries no words. A receipt carrying any other words is refused.
- **Once per message, and only after the first.** The Identity Agent accepts one for a message, and only when the delivery receipt for that message was taken: never for a message still queued or given up on. A second one, or one that came first, is refused. When several for one message arrive at once, exactly one is kept: the place for it is claimed before the entry is appended, and given back if the append fails.
- **Said when a turn starts on a message.** A body that is started for a message says it as its turn begins, after the delivery receipt. A body that takes its asks from an inbox says it when it takes an ask from that inbox. A message that starts no turn gets none: a turn the host starts on its own, with no message to answer and no sender waiting, has nothing to say it about, and a message the body refuses is answered by its failure notice, not by a start. A body that cannot say it must not stop the turn: the message is already taken.
- **What a sender does with it.** The back end of a utility app that a person writes to an AI agent through reads it from the conversation's trail as the Identity Agent has checked it (ADR-068) and, when it never comes, may send the same message again under the same id. ADR-068 step 2 says an id already seen returns the earlier result, so the resend posts nothing twice. The store that applies that rule is not in this repository, so this ADR does not say that every Identity Agent does so yet: a sender checks the trail for that id first, and resends only when no entry carries it. An AI agent that asked another records the ask as started when the second receipt comes, and never moves it back to delivered whatever order the two receipts arrive in.

**Not pinned in this repository yet.** The message format in `identity-agent-core/agentmessage` and the trail checker in `identity-agent-core/conversationbundle` do not distinguish a second receipt from the first, there is no test vector for one, and the rules above are applied by a message store outside this repository. This amendment is what an implementation is to follow, and a vector with the words `turn started` and a checker rule for once-per-message and after-the-first are the work that makes it checkable here.

A reader built before this amendment reads the second receipt as one more receipt and, if its store refuses a second receipt for one message, refuses it; that fails safe, since the sender then simply sees no start.
