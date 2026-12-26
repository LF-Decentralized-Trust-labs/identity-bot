package server

// Owner consent, the answering half: the owner's device posts its signature
// over an Ask of action 10, and this Identity Agent checks it is the owner's
// key over this Ask, then runs the frozen request once.
//
// The callback is open, as action 9's is: anybody who saw the code can post
// here. So an answer that does not hold changes nothing: the Ask stays
// waiting, the refusal is kept for whoever reads how it stands, and nothing
// runs. The string the signature is checked over is built here, from this
// Identity Agent's own identifier and the request it stored; of the answer,
// only the timestamp goes into it.

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"identity-agent-core/internal/boundedread"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/login"
)

// maxConsentReason bounds the handler's reason kept with an Ask that was not
// carried out.
const maxConsentReason = 300

// consentRefusal is an answer that does not hold: the status and the plain
// reason, kept on the Ask for the status read.
type consentRefusal struct {
	status int
	reason string
}

func (e *consentRefusal) Error() string { return e.reason }

func consentRefused(status int, format string, a ...any) *consentRefusal {
	return &consentRefusal{status: status, reason: fmt.Sprintf(format, a...)}
}

// handleOwnerConsentCallback is POST /api/owner-consents/callback?session=.
func (s *CoreServer) handleOwnerConsentCallback(w http.ResponseWriter, r *http.Request) {
	body, err := boundedread.All(r.Body, boundedread.Document)
	if err != nil {
		http.Error(w, "bad json", boundedread.Status(err))
		return
	}
	var in ownerConsentAnswer
	if err := json.Unmarshal(body, &in); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	token := r.URL.Query().Get("session")

	rec, proof, refusal := s.checkOwnerConsentAnswer(token, in)
	if refusal != nil {
		if rec != nil && refusal.status != http.StatusNotFound {
			s.noteConsentRefusal(rec.ID, refusal.reason)
		}
		log.Printf("[owner-consent] an answer was not accepted: %s", refusal.reason)
		http.Error(w, refusal.reason, refusal.status)
		return
	}

	// Under the one lock every consented request runs under, for the whole
	// of running it: what the request changes checked again, so an Ask over
	// a state another consent has just changed runs nothing; then checked
	// again that it still waits under the key state it was made under, and that
	// the machine that asked is still let in; and written as executing with
	// the consent before anything runs, so a restart part-way through closes
	// it as unknown and never runs it again.
	running := &s.ownerConsents().running
	running.Lock()
	defer running.Unlock()
	if refusal := s.theRequestIsAsAsked(rec); refusal != nil {
		s.noteConsentRefusal(rec.ID, refusal.reason)
		http.Error(w, refusal.reason, refusal.status)
		return
	}
	var frozen ownerConsentRecord
	refusal = nil
	err = s.withOwnerConsents(func(q *ownerConsentQueue) error {
		held, ok := q.records[rec.ID]
		if !ok {
			refusal = consentRefused(http.StatusNotFound, "this request is no longer kept")
			return nil
		}
		if st, outcome, ended := s.effectiveOutcome(held, time.Now().UTC()); st != ownerConsentPending {
			if outcome == outcomeWithdrawn && ended != "" {
				refusal = endedWithTheAsker(ended)
				return nil
			}
			refusal = consentRefused(http.StatusConflict, "this request has already been answered or has ended (%s)", orState(outcome, st))
			return nil
		}
		// Asked last: a machine removed after this is one whose request was
		// already running. effectiveOutcome lets what it could not read pass, so
		// both are asked again for an answer that was read.
		if refusal = s.theKeyStateIsAsAsked(held); refusal == nil {
			refusal = s.theAskerIsStillLetIn(held)
		}
		if refusal != nil {
			held.Reason = "an answer was refused: " + clipReason(refusal.reason)
			return nil
		}
		held.State, held.Consent = ownerConsentExecuting, &proof
		if err := s.saveOwnerConsentsLocked(q); err != nil {
			held.State, held.Consent = ownerConsentPending, nil
			return err
		}
		frozen = *held
		frozen.Body = slices.Clone(held.Body)
		return nil
	})
	if err != nil {
		log.Printf("[owner-consent] could not record that a request is running, so it was not run: %v", err)
		http.Error(w, "this Identity Agent could not record the approval, so nothing was done", http.StatusServiceUnavailable)
		return
	}
	if refusal != nil {
		http.Error(w, refusal.reason, refusal.status)
		return
	}

	status, out, runErr := runConsented(s, &frozen, proof)
	outcome, reason := outcomeDone, ""
	switch {
	case runErr != nil:
		outcome, reason = outcomeNotCarriedOut, clipReason(runErr.Error())
	case status < 200 || status > 299:
		outcome, reason = outcomeNotCarriedOut, handlersReason(status, out)
	}
	if err := s.withOwnerConsents(func(q *ownerConsentQueue) error {
		held, ok := q.records[rec.ID]
		if !ok {
			return errors.New("the request is no longer kept")
		}
		held.State, held.Outcome, held.Reason, held.ResultStatus, held.Closed =
			ownerConsentClosed, outcome, reason, status, time.Now().UTC()
		return s.saveOwnerConsentsLocked(q)
	}); err != nil {
		// What ran, ran. The record stays executing on disk and is closed as
		// unknown at the next start: it is never run again.
		log.Printf("[owner-consent] the outcome of a request the owner approved could not be recorded: %v", err)
	}
	reply := map[string]interface{}{"outcome": outcome, "status": status}
	if json.Valid(out) {
		reply["body"] = json.RawMessage(out)
	} else if len(out) > 0 {
		reply["body"] = string(out)
	}
	if reason != "" {
		reply["reason"] = reason
	}
	jsonreply.Write(w, http.StatusOK, reply)
}

// checkOwnerConsentAnswer says why in is not the named owner's consent to the
// Ask the session names, in the order the checks must be made; and, when it
// is, gives the Ask and the consent as it will be kept. A refusal
// changes nothing but the refusal noted.
func (s *CoreServer) checkOwnerConsentAnswer(token string, in ownerConsentAnswer) (*ownerConsentRecord, ownerConsentProof, *consentRefusal) {
	var rec *ownerConsentRecord
	no := func(f *consentRefusal) (*ownerConsentRecord, ownerConsentProof, *consentRefusal) {
		return rec, ownerConsentProof{}, f
	}
	now := time.Now().UTC()

	// 1. A waiting, unexpired Ask, and this Ask's nonce.
	var state, outcome, ended string
	if err := s.withOwnerConsents(func(q *ownerConsentQueue) error {
		for _, held := range q.records {
			if token != "" && held.Token == token {
				c := *held
				rec = &c
				state, outcome, ended = s.effectiveOutcome(held, now)
			}
		}
		return nil
	}); err != nil {
		return no(consentRefused(http.StatusServiceUnavailable, "the requests to the owner cannot be read"))
	}
	if rec == nil {
		return no(consentRefused(http.StatusNotFound, "session not found"))
	}
	switch {
	case outcome == outcomeExpired:
		return no(consentRefused(http.StatusGone, "this request is no longer open"))
	case outcome == outcomeVoid:
		return no(madeUnderOtherKeys())
	case outcome == outcomeWithdrawn && ended != "":
		return no(endedWithTheAsker(ended))
	case state != ownerConsentPending:
		return no(consentRefused(http.StatusConflict, "this request has already been answered or has ended (%s)", orState(outcome, state)))
	}
	if subtle.ConstantTimeCompare([]byte(in.Nonce), []byte(rec.Nonce)) != 1 {
		return no(consentRefused(http.StatusUnauthorized, "this answer is not to this request"))
	}
	if refusal := s.theKeyStateIsAsAsked(rec); refusal != nil {
		return no(refusal)
	}

	// 2. The owner the Ask names, whom the key log names as an owner now, by
	// a key this Identity Agent can check; and one owner only.
	if in.Owner == "" || in.Owner != rec.Owner {
		return no(consentRefused(http.StatusUnauthorized, "this answer is not from the owner this request was for"))
	}
	agent := s.thisIdentityAgentsIdentifier()
	if owners, err := s.ownersOfOwnIdentity(agent); err == nil && len(owners) > 1 {
		return no(consentRefused(http.StatusConflict, "%s", manyOwnersRefusal))
	}
	pub, ok := s.namedOwnersKey(in.Owner)
	if !ok {
		return no(consentRefused(http.StatusUnauthorized, "that is not an owner this Identity Agent's key log names, with a key it can check"))
	}

	// 3. Signed now.
	signedAt, err := time.Parse(time.RFC3339, in.Timestamp)
	if err != nil {
		return no(consentRefused(http.StatusUnauthorized, "the answer's timestamp is not RFC3339"))
	}
	if d := now.Sub(signedAt); d > signedRequestWindow || d < -signedRequestWindow {
		return no(consentRefused(http.StatusUnauthorized, "the answer was not signed within the %s window", signedRequestWindow))
	}

	// 4. By that key, over this Identity Agent, this request and this Ask.
	message := canonicalOwnerConsentOver(agent, rec.Method, rec.Path, in.Timestamp, rec.BodyDigest, rec.ID)
	if in.Signature == "" {
		return no(consentRefused(http.StatusUnauthorized, "the answer carries no signature"))
	}
	if good, err := login.VerifyString(message, in.Signature, pub); err != nil || !good {
		return no(consentRefused(http.StatusUnauthorized, "the signature is not the owner's over this request"))
	}
	pqKey, pqAt, err := s.ownerPostQuantumKey(&OwnerAuthority{AID: in.Owner, PublicKey: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		return no(consentRefused(http.StatusUnauthorized, "whether the owner signs with a second key cannot be told: %v", err))
	}
	if pqKey != "" {
		if err := thePostQuantumSignatureOver(in.SignaturePQ, pqKey, pqAt, message); err != nil {
			return no(consentRefused(http.StatusUnauthorized, "%v", err))
		}
	}

	// 5. The key state the Ask was made under is still this Identity
	// Agent's newest. Read again here, after the signature: a later one
	// voids the Ask (a status read says so from now on).
	if refusal := s.theKeyStateIsAsAsked(rec); refusal != nil {
		return no(refusal)
	}

	// 6. The machine that asked is still let in, as the door would let it in:
	// the key log kept here level with the identity's witnesses, which may
	// hold its removal, and its grant standing. Checked before the signature
	// is spent, and its grant again under the run lock.
	if rec.AskedBy.Kind != "owner" {
		if err := s.theLogKeptHereIsLevel(); err != nil {
			return no(theAskerCouldNotBeRead())
		}
	}
	if refusal := s.theAskerIsStillLetIn(rec); refusal != nil {
		return no(refusal)
	}

	// 7. The request is still the act the owner was shown, and what it
	// changes is as it was when they were asked. Checked here so a stale
	// answer spends nothing, and again under the run lock.
	if refusal := s.theRequestIsAsAsked(rec); refusal != nil {
		return no(refusal)
	}

	// 8. Never used before.
	if rememberSignature(in.Signature, now) {
		return no(consentRefused(http.StatusConflict, "this approval was already used"))
	}
	return rec, ownerConsentProof{Owner: in.Owner, Signed: message, Signature: in.Signature,
		SignaturePQ: in.SignaturePQ, AskDigest: rec.ID}, nil
}

// theKeyStateIsAsAsked refuses an answer to rec unless the key state it was made
// under is still this Identity Agent's newest. Where that cannot be read,
// nothing runs and the Ask still waits.
func (s *CoreServer) theKeyStateIsAsAsked(rec *ownerConsentRecord) *consentRefusal {
	ks, err := readOwnKeyState(s)
	if err != nil {
		return consentRefused(http.StatusServiceUnavailable,
			"whether this organisation's keys or owners changed after the owner was asked could not be read, so nothing was done; the request still waits, and cannot be approved until that can be read")
	}
	if ks != rec.KeyState {
		return madeUnderOtherKeys()
	}
	return nil
}

func madeUnderOtherKeys() *consentRefusal {
	return consentRefused(http.StatusGone, "this organisation's keys or owners changed after the owner was asked, so this approval cannot be used; ask again")
}

// theRequestIsAsAsked says why rec's frozen request is no longer what the
// owner was asked to approve: its act is no longer offered; its path now
// routes to another handler than the act's (the router changed while the Ask
// waited, say an add-on was updated); or what it changes has moved.
func (s *CoreServer) theRequestIsAsAsked(rec *ownerConsentRecord) *consentRefusal {
	act, ok := s.actFor(rec.Act)
	if !ok {
		return consentRefused(http.StatusConflict, "this Identity Agent no longer offers this request for the owner's approval")
	}
	routedTo, params := s.routeOf(rec)
	if routedTo != rec.Act {
		return consentRefused(http.StatusConflict, "this request is no longer handled as it was when the owner was asked; ask again")
	}
	if rec.Precondition.State != "" {
		frozen := FrozenRequest{Method: rec.Method, Path: rec.Path, Body: slices.Clone(rec.Body), Params: params}
		state, _, err := act.StateOf(frozen)
		if err != nil || state != rec.Precondition.State {
			return consentRefused(http.StatusConflict, "this changed since you were asked")
		}
	}
	return nil
}

// routeOf is the act rec's request routes to now, "METHOD pattern" as acts
// are registered, and the route's parameters of it, read again from the
// router as the request will be run.
func (s *CoreServer) routeOf(rec *ownerConsentRecord) (string, map[string]string) {
	if s.router == nil {
		return "", nil
	}
	probe, err := consentRequestAsRun(rec.Method, rec.Path, nil)
	if err != nil {
		return "", nil
	}
	pattern, params := matchedRoute(s.router, probe)
	if pattern == "" {
		return "", nil
	}
	return probe.Method + " " + pattern, params
}

// noteConsentRefusal keeps why the latest answer to an Ask was refused, for
// the status read, without changing how it stands.
func (s *CoreServer) noteConsentRefusal(id, reason string) {
	_ = s.withOwnerConsents(func(q *ownerConsentQueue) error {
		if held, ok := q.records[id]; ok && held.State == ownerConsentPending {
			held.Reason = "an answer was refused: " + clipReason(reason)
		}
		return nil
	})
}

// handlersReason is the reason a handler gave for not doing what was asked:
// its JSON error (and detail), or its text, short.
func handlersReason(status int, body []byte) string {
	var said struct {
		Error   string `json:"error"`
		Detail  string `json:"detail"`
		Details string `json:"details"`
	}
	why := ""
	if json.Unmarshal(body, &said) == nil && said.Error != "" {
		why = said.Error
		if d := said.Detail + said.Details; d != "" {
			why += ": " + d
		}
	} else {
		why = strings.TrimSpace(string(body))
	}
	if why == "" {
		why = http.StatusText(status)
	}
	return clipReason(fmt.Sprintf("%d %s", status, why))
}

func clipReason(why string) string {
	why = strings.Join(strings.Fields(why), " ")
	if r := []rune(why); len(r) > maxConsentReason {
		why = string(r[:maxConsentReason-1]) + "…"
	}
	return why
}

func orState(outcome, state string) string {
	if outcome != "" {
		return outcome
	}
	return state
}
