# ADR-094: An Owner Consents From the Device That Holds Their Key to a Request Somebody Acting for Them May Not Make

**Status:** Accepted (2026-12-14)
**Date:** 2026-12-14
**Deciders:** Rob Andersen
**Amends:** ADR-050, by its Amendment 5 (its list of actions closed to a controller gains `POST /api/owner-consents/{id}/decline`, decision 3)
**Builds on:** ADR-045 (every asset gets an identity and a grant), ADR-050 (one check for controller actions, and the actions closed to a controller), ADR-077 Amendment of 2026-12-13 (an owner the key log names signs on their own device, through Ask action 9), ADR-087 (an owner's key log anchors the Identity Agent it founds)

---

## Context

An organisation's Identity Agent obeys its owner. The owner's key is an owner identity that the owner's own device minted for that organisation, and the key never leaves that device (ADR-087). The organisation's daily work is done from a computer the owner authorised, a controller, which signs as itself and never holds the owner's key (ADR-050).

Some acts are the owner's alone: confirming a machine as an AI agent's body, or giving an AI agent a capability that lets it act with more of the organisation's authority. A controller that asks for one is refused, rightly. Until now the only way through was for the owner to make the same request themselves, signed with their key. From the device that holds the key, that meant rebuilding the request on a phone or tablet that has no screen for it. In practice, the owner either could not do it or was pushed to copy the key to the controller, which is the one thing the design exists to prevent.

What is needed is a way for the owner to say yes, on their own device, to exactly the request the controller was refused. The request runs only after that yes, and it runs as the owner's request, recorded as theirs. The person only decides: nobody reads, types or compares a code to do it.

## Decision

1. **Ask action 10, `owner_consent`.** When a controller (or the owner) is refused an act that an add-on registered for consent, it may ask the organisation's Identity Agent to ask the owner. The Identity Agent checks the request is a registered act, freezes the request exactly as asked, and makes an Ask of action 10, signed with its own identity key in force, its `signer_oobi` naming itself. It keeps the Ask's exact bytes and serves them at a pointer the owner opens by scanning a code. The Ask carries:
   - `agent`, `agent_oobi` and `signer_oobi`: the Identity Agent asking, and where its key log is served;
   - `nonce`, `dt`, `expiry` (at most 7 days after `dt`) and `session_token`, as other Asks have them;
   - `to`: the owner it is for, by identifier;
   - `params.act`: the registered act, as `METHOD /pattern`;
   - `params.request`: `method`, `path`, `body_b64` and `body_digest` (Blake3-256 of the body, CESR qb64), the request exactly as it will run. The path is the string the Identity Agent's router routes on, so the route and its parameters an act reads when the owner is asked are the ones the handler is given when it runs;
   - `params.precondition`: either `state`, the digest of the thing the act changes, as the act reports it now, or `none`, with the reason no check is needed;
   - `params.shown`: the plain lines the owner reads, 1 to 8 of them, each at most 300 characters. The act writes them from the frozen request and the Identity Agent's own records. A name somebody chose is quoted, put on one line and cut to 40 characters, with anything inside it that reads as a double quotation mark (the marks Unicode's confusables data maps to two apostrophes, the angle quotes, a run of single quotes) shown as one apostrophe, so it cannot close its own quote. No line, label or path holds a control character, a format character (zero-width characters, the byte order mark, the bidirectional marks) or a line or paragraph separator. The one exception is a joiner where it changes how a word is drawn, in the contexts RFC 5892 (Appendix A.1, A.2) and emoji sequences allow: either joiner after a virama, and a zero-width joiner between the Bengali ra and a virama; a zero-width non-joiner after a letter that joins on its left and before one that joins on its right (Joining_Type); a zero-width joiner between two emoji that a listed emoji sequence (UTS #51) joins. Both sides hold text to this one rule;
   - `params.asked_by`: who asked, a controller by the label the owner gave it, or the owner;
   - `params.key_state`: the SAID of the Identity Agent's newest establishment event when the Ask was made.

   The Ask's identifier everywhere is the Blake3-256 digest of its exact bytes (`askDigest`).

2. **What the owner signs: `IA-CONSENT-V1`.** Seven lines: the form, the Identity Agent it is for, the method upper-cased, the path, the time the device signed, the body's digest, and the Ask's digest. The exact form and worked examples are in `identity-agent-core/contracts/owner-consent/owner-consent.md`. Lines 2 to 6 are those of an owner's request (`IA-REQ-V2`). This is a different statement, not a newer version of it. An owner's request says "do this now". A consent says "do this, as you showed it to me in that Ask". The gate's check of an owner's request rebuilds `IA-REQ-V2` and never accepts a consent. So a consent can never be presented as an owner's request, at any route, and an owner's request can never answer an Ask.

3. **What the owner's device checks before it shows anything** (and again before it signs):
   - the Ask is of action 10, with every field present, and `signer_oobi` names `agent`; the Ask's signature checks against the key log that OOBI serves, which must derive `agent`;
   - `agent` is an Identity Agent this device adopted with a standing, and the owner identity this device recorded for it is one this device minted, has not given up, knows no duplicity for, and is listed in `to`. Otherwise: "This request is for an organisation this device does not own";
   - the method is one of GET, POST, PUT, PATCH or DELETE; the path starts `/api/` and matches `act` segment by segment; `body_digest` is the digest of `body_b64`;
   - `shown` and `asked_by` are within the bounds of decision 1, with no control, format or line-breaking characters;
   - the Ask was served from the host its `agent_oobi` names, so a copy served elsewhere collects nothing.

   The device then shows who asks, the exact lines, when the Ask ends, and Approve and Decline, on its existing consent screen. The organisation is named by this device's own name for it. On Approve, the device signs `IA-CONSENT-V1` with the owner identity's key, inside its core; the key never leaves the core. It posts `{nonce, owner_aid, timestamp, signature[, signature_pq]}` to the callback at the host the Ask was served from, as the answer to action 9 is posted. A Decline is the owner's ordinary signed request to decline the Ask, `POST /api/owner-consents/{id}/decline`. That route is added to ADR-050's list of actions closed to a controller at any score (ADR-050 Amendment 5): only the owner declines, and the gate refuses anybody else before the handler runs.

4. **What the organisation's Identity Agent checks when the answer comes, before anything runs.** All of these must hold, or nothing runs and the Ask stays open, so a bad answer from anybody who saw the code ends nothing:
   - the session names an open, unexpired Ask, and the nonce is that Ask's;
   - `owner_aid` is in the Ask's `to`, and the Identity Agent's key log names it as an owner now, with a key it can check (the key a verified log for that owner puts in force, moving only forward from the key sealed for them; never an unverified contact record). There is exactly one owner;
   - the timestamp is within two minutes of the Identity Agent's clock;
   - the signature verifies over `IA-CONSENT-V1` as the Identity Agent builds it from its own identifier, the frozen method, path and body digest, the answer's timestamp, and the stored Ask's digest, under that key; where the owner's log puts a post-quantum key in force, `signature_pq` must verify too;
   - `key_state` is still the SAID of the Identity Agent's newest establishment event; otherwise the Ask closes `void`;
   - the frozen path still routes to the act the owner was shown; otherwise the answer is refused and the Ask stays open;
   - the act's state is still the frozen precondition, unless it declared none; otherwise the answer is refused as "this changed since you were asked", and the Ask stays open, so a stale approval runs nothing. One consented request runs at a time, and the route and the state are checked again under that lock, so two Asks over the same state answered at once cannot both run;
   - the signature has not been used before.

5. **The organisation keeps the request and runs it once.** The owner's device never sends the request. The Identity Agent writes the Ask as `executing`, with the consent, to disk; runs the frozen request once through its own router; and closes the Ask `done` (a 2xx answer) or `not_carried_out` (with the handler's reason). The handler's answer goes back to the owner's device. An Ask found `executing` when the Identity Agent starts is closed `unknown`, never run again.

6. **How the gate admits the request it runs.** The Identity Agent builds the request itself, from the bytes it froze. It marks it with the consent as a value in the request's context and with an in-process address that no connection can have. Only the two together are the mark: a request from the network has no context value, whatever address it shows, and is judged as any other request. The gate, finding the mark, checks again that the consent names this Identity Agent, this method and path, and the Ask; that it is the owner's signature; and that the body is the one signed (read against the signed digest, at the route's bound). It then admits the request as the owner's, on an owner route or a scoped route, and as nothing else: no controller is named on it. It never admits a route closed to a controller at any score (the root of trust, rotation, recovery and the rest of ADR-050's list): an add-on cannot register one, and the gate refuses one anyway with that route's reason. Nor does it admit a route no act is registered for.

7. **What is recorded.** A credential issued under a request run on a consent keeps, as its authorising request, the kind `owner`, the owner's identifier as signer, the `IA-CONSENT-V1` string exactly as signed, the signature(s), and what the body asked for, as for an owner's request. `authorisation.Check` accepts the seven-line form beside `IA-REQ-V2` and `IA-REQ-V1`: line 2 must be the credential's issuer, lines 3 to 6 are read as an owner's request's are, and the signature is checked under the owner's key. Line 7, the Ask's digest, is recorded and not checked there: the Ask is not part of the credential. That the owner was shown that Ask is the issuing Identity Agent's record.

8. **Who may ask.** The owner, or a controller the owner authorised. Never an AI agent's token, a utility app's back end or any other scoped caller. A controller may have at most 5 Asks open at once, and one identical to an open Ask is refused; the asker that has that Ask open is given it back (its identifier, pointer, expiry, lines and state), so it can show the code again or withdraw it, and nobody else learns of it. If the state the request changes, or the lines the owner would be shown, have moved since that Ask was made, it could never be approved: it is closed as withdrawn, replaced by a new Ask. At most 256 Asks are kept. When that is reached, Asks that have ended are forgotten to make room, never one still open or running: first the asker's own, oldest first; then those of any asker keeping more than a quarter of the store, the one keeping the most first; then other askers' that ended more than a day ago, oldest first. So one controller asking again and again pushes out its own history and cannot hold the whole store, and an asker within its share can read how an Ask ended for at least a day after it ended. Four controllers each holding exactly its share can still fill the store with fresh history, and then keep any other controller from asking for up to a day; the owner can still ask. Whoever asked for a forgotten Ask can no longer read how it ended. A controller is refused when nothing may be forgotten; the owner's own asking never is. If the Identity Agent cannot read its own key state, nothing is forgotten and the Ask is refused. Asking authorises nothing; only the owner's signature does.

## Consequences

- The action code registry gains action 10, `owner_consent`, with the fields of decision 1.
- The core gains the Identity Agent's side (decisions 1, 4, 5, 6 and 8), the owner's device's side (decision 3), and the form in `contracts/owner-consent/`, with worked examples and an independent check.
- An add-on registers an act for a route it mounted, with the lines the owner reads and the state the act changes. An act on a route closed to a controller is refused at registration.
- `authorisation.Check` accepts a credential issued on a consent. A verifier that knows only `IA-REQ-V2` refuses one, as it refuses any form it does not know.
- A handler that asks whether its caller is the owner, or the owner or its controller, is answered yes for a request run on a consent. A handler that names the controller that asked finds none.

## Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| Nothing has run on a real device: the new signed form has been proved in-process only | Not built yet | Partly: approving from a phone is the case it exists for. It is proved on a phone built from the merged code before the form is called done | Run it on an Android phone and an iPhone | tracked |
| The owner's device takes the organisation's signing key from the key log the organisation itself serves, not from its witnesses | Not built yet | No: the Ask must also name an Identity Agent this device founded and recorded, and the organisation refuses an answer once its newest establishment event moves | Read the organisation's key log from its witnesses before showing the Ask, waiting while they lag | tracked |
| An organisation with more than one owner cannot be asked; the request is refused and says so | Not built yet | No, for an organisation with one owner | Show the Ask to each owner, and run the request when the owners' threshold has consented | tracked |
| The device's unlock before the owner key signs is asked by its front end, not required by the key | Not built yet | No | Require the person's presence in the device's key store before the core signs | tracked |
| The owner is reached only by scanning a code shown where the request was asked | Not built yet | No | Deliver the Ask to the owner's device directly | tracked |
| One consented request runs at a time, with no time limit around its handler, so a handler that is slow, or hangs, holds every other approval until it returns | Accepted by design | No: only an answer the owner signed reaches that point, and consents are rare. A time limit could end the wait but not a handler running in this process, which would then finish after its Ask was closed and say something different from what was recorded. A handler an act registers for must return promptly | none needed | none needed |
| Spent consent signatures are remembered in memory; the Ask's executing state, kept on disk, is what stops a second run across a restart | Accepted by design | No | none needed: the Ask runs at most once whatever the signature memory holds | none needed |
| The words the device shows are written by the organisation's Identity Agent | Accepted by design | No: the requester is the owner's own organisation, and the device signs the digest of exactly those words | Renderers on the device for the highest acts, if wanted | none needed |
| A joiner between two emoji that are only part of a listed sequence is kept, so 👨‍👩 and 👨👩 read the same and are quoted apart | Not built yet | No: it needs a name somebody chose shown beside its look-alike, and a joiner anywhere else is still refused | Match whole listed emoji sequences | tracked |
| The Ask's digest on the last line of the signed form cannot be checked from a credential | Accepted by design | No: the issuing Identity Agent checked it before it ran the request, and keeps the Ask | none needed: a verifier who needs it asks the issuer for the Ask | none needed |