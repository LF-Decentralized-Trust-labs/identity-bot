# ADR-096: The Identity Agent Sends an AI Agent the Task of an Order Its Owner Approved

**Status:** Proposed (2026-12-28)
**Date:** 2026-12-28
**Deciders:** Rob Andersen
**Amends:** ADR-047 (AI agents talk through the Identity Agent that holds them), ADR-077 (a conversation closes by a signed entry), ADR-086 (a conversation is opened for an objective and ends with it)
**Builds on:** ADR-045 (every asset gets an identity and a grant from one schema template), ADR-047, ADR-068 (a conversation's trail keeps who said what, never the words)

---

## Context

An owner may want an AI agent to do a task at set times: a summary each morning, a check each hour. Nobody is there at that time to sign the words. ADR-047 gives every entry its sender's proof, and lets only a person or an AI agent open a conversation.

The Identity Agent already holds the owner's approvals, gives each AI agent its instructions and lends it its sign-in, and the computer an AI agent runs on takes all of that from it. A task the Identity Agent answers for therefore gives it no power it does not have.

## Decision

1. **The Identity Agent is a party.** Under an order the owner approved, it opens one conversation for each run, with an ask of its own to the AI agent. The entry is from the Identity Agent's identifier and opened by it, at sequence 1 and depth 0, answering nothing, and carries `standing_order`. It closes that conversation with an entry of its own (decision 2).

   The ask and the close carry:

   | Field | What it says |
   |---|---|
   | `order_id` | which order: 1 to 128 of letters, digits, `-` and `_` |
   | `order_version` | which form of it, from 1 |
   | `order_digest` | the digest of the AI agent's identifier and what was ordered of it |
   | `due` | when this run was planned: RFC 3339 in UTC, whole seconds |
   | `approved_by` | the digest that names the owner's approval |

2. **The close.** Kind `close`, from and opened by the Identity Agent, to the same AI agent, after the first entry, at depth 0, with no words and the same `standing_order`, all five fields. It says only that the run's conversation ended: an answer, a failure, no answer in time and a withdrawn order read alike, and the reason stays with the order at the Identity Agent. It is the one close that names whom it is to. What may follow it is what may follow any close. The computer accepts it whatever order is in force, so that changing an order leaves no run that nobody can end.

3. **What proves them.** The Identity Agent's countersignature over a record that names the approval. It is the Identity Agent's word that the owner approved, not the owner's signature, and nobody outside the Identity Agent can check `approved_by`. A field `owner_proof` is reserved for the owner's own signature. It is not part of this form, and a record that carries it is refused: a program of this form that later meets one refuses that entry, as it does any unknown field, and goes on reading the conversation.

4. **How they are checked.** `Record.CheckSenderProof` and `CheckPeerProof` refuse a record that names a standing order. `Record.CheckStandingOrder(identityAgent)` is the one check that accepts the two forms, each held strictly, against the identifier of the Identity Agent the reader already trusts, so no reader can forget which one that is. The check is made against the Identity Agent the reader trusts, so a record that an AI agent countersigns for itself is refused. The record carries no other sender's proof, no grant, computer, person, refusal, outcome or notice, and is read exactly as written: its keys are the ones this form has, none of them null. The schema alone doesn't decide: that `from` and `opened_by` are the Identity Agent the reader trusts and `to` is not, that the Identity Agent's ask or close in such a conversation names the order, that `due` is a real time, and that each digest is the one spelling of its 32 bytes, are checked besides.

5. **What a bundle's checker accepts.** An opening by this check alone, and a close that names a standing order only in the conversation that order's ask opened, with the same five fields and the same AI agent. In such a conversation, replies, failure notices and progress notes may be addressed to the Identity Agent, as receipts already may. So may its own note that the computer holding the run's ask was lost (`body-lost`), under what holds for any ask: the conversation is open, the reason is given, and it is said once. No other outcome is addressed to it; `closed-unanswered` goes to the AI agent that owed the answer. The AI agent the order is for stands in the opener's place: an ask further down the chain reaches no further than that AI agent could (ADR-047).

6. **What the computer checks.** The form of each entry, ask or close, with `CheckStandingOrder` and the Identity Agent it enrolled with. That a close names the five fields and the AI agent of the ask that opened its conversation is held by the bundle's checker (decision 5), not by the computer, where a close starts and ends no work. It also holds the order of an ask to the one in force, which the Identity Agent names when the computer asks for its configuration (`standing_order`: `order_id`, `order_version`, `order_digest`), and refuses a run whose `due` is more than 24 hours old, or more than 24 hours ahead, by its own clock; the two clocks may differ by less. A run it has already taken up and is handed again is acknowledged, not refused, so a later change of the order posts no failure for work already done. A program that can do this says so in that request. A program that knows nothing of standing orders finds no proof it knows, refuses the entry and runs nothing.

## What this amends

1. **ADR-047.** A bare identifier as `from` named an AI agent. It may now be the Identity Agent, which also receives the answers, and the ask that opens a conversation may be its own.
2. **ADR-077.** A close was signed by its opener or the owner. The Identity Agent is the opener of a run's conversation, and its close is the countersigned record of decision 2, with no other signature.
3. **ADR-086**, which is proposed: its table lets the Identity Agent open a conversation under a standing order, beside a person and an AI agent. The objective is the order's task, and the budgets are those of the AI agent asked. Its close of a run says neither `completed`, `failed` nor `cancelled`, the one exception to that table's words for a close.

## What stays the Identity Agent's word

That the owner approved the order, what the order says, that the run was due when `due` says, and that it was opened once. A record's checker holds only the form of the order and who countersigned it. As for every conversation, the Identity Agent keeps no words: whoever keeps them adds them to an exported bundle (ADR-068).
