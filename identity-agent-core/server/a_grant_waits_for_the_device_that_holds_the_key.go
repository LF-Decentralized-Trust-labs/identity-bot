package server

// A grant issued where the identity's key is held on another device.
//
// Issuing a Controller Grant or an AI Agent Grant appends an interaction to
// the identity's key log, which only the device holding the key may sign.
// Where that is another device, the grant is built here exactly as it will be
// issued, checked against the signed request it rests on, and kept; the
// interaction that anchors it is queued for that device to sign, together
// with the credential and its issuance event, so the device can check what it
// is asked to sign and show what the credential itself says
// (authorisation.WhatSigningGrants), never anything written here about it.
// Where the identity has no registry yet, the registry's inception is asked
// for first, and the grant is built on it once it is signed.
//
// When a signature comes back it must be over the request's own payload,
// which must be the interaction kept; the credential is derived again from
// what was kept and compared; the machine or AI agent must still be there and
// still be what the grant says; and nothing may have been granted it
// meanwhile. Only then is the grant appended with that signature. At most one
// grant waits for each machine or AI agent: asking again, or removing it,
// withdraws the one waiting. Nothing is written into the key log here
// unsigned.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// The signing requests for a grant's, and a registry's, anchoring interaction.
const (
	signingKindGrant    = "grant-issuance"
	signingKindRegistry = "registry-inception"
	// signingKindRevocation withdraws a grant the device signed that is not
	// wanted here (the_device_log_is_adopted.go).
	signingKindRevocation = "grant-revocation"
	// waitingBehind is a grant kept behind the interaction already waiting:
	// only one interaction waits at a time, since each extends the same tip.
	waitingBehind = "behind"
)

// grantSpec is everything a grant is built from, so it can be built again.
type grantSpec struct {
	Schema        string                   `json:"schema"`
	Issuer        string                   `json:"issuer"`
	Claims        map[string]interface{}   `json:"claims"`
	Edges         map[string]interface{}   `json:"edges,omitempty"`
	Holder        string                   `json:"holder"`
	Expiry        string                   `json:"expiry,omitempty"`
	RequestDigest string                   `json:"request_digest,omitempty"`
	About         string                   `json:"about,omitempty"`
	Grant         string                   `json:"controller_grant,omitempty"`
	GrantSchema   string                   `json:"controller_grant_schema,omitempty"`
	Request       *coretypes.SignedRequest `json:"request,omitempty"`
	// The creator's grant (with its schema) and body credential, for a request
	// an AI agent's body made.
	CreatorGrant       string `json:"creator_grant,omitempty"`
	CreatorGrantSchema string `json:"creator_grant_schema,omitempty"`
	CreatorBody        string `json:"creator_body,omitempty"`
}

func (g grantSpec) by() coretypes.Authority {
	return coretypes.Authority{About: g.About, ControllerGrant: g.Grant, ControllerGrantSchema: g.GrantSchema, Request: g.Request,
		CreatorGrant: g.CreatorGrant, CreatorGrantSchema: g.CreatorGrantSchema, CreatorBody: g.CreatorBody}
}

// pendingIssuance is what waits for the device that holds the identity's key:
// a grant built and waiting for its interaction to be signed, or a registry's
// inception the grant waits behind.
type pendingIssuance struct {
	Kind     string                    `json:"kind"`
	Spec     grantSpec                 `json:"spec"`
	Prepared *drivers.PreparedIssuance `json:"prepared,omitempty"`
	Registry *drivers.PreparedRegistry `json:"registry,omitempty"`
	// Delegation, with the asset it is for, is a delegated identity's
	// approval; AssetID alone, on a row kept behind, is one still to be built.
	Delegation *drivers.PreparedDelegation `json:"delegation,omitempty"`
	AssetID    string                      `json:"asset_id,omitempty"`
	// Revocation, with the credential it withdraws, is a grant the device
	// signed that is not wanted here. Revokes names that credential.
	Revocation  *drivers.PreparedRevocation `json:"revocation,omitempty"`
	Revokes     string                      `json:"revokes,omitempty"`
	RevokedAcdc []byte                      `json:"revoked_acdc,omitempty"`
	// Now marks a withdrawal the owner asked for (groupOf).
	Now bool `json:"now,omitempty"`
	// Place is the row it was first kept as, so that what is built again keeps
	// its place among the rest.
	Place string `json:"place,omitempty"`
	// Closed says why an interaction no longer waits here (withdrawn): it is
	// kept, since the device may already have signed it, until the key log
	// moves past its place.
	Closed string `json:"closed,omitempty"`
}

// interaction is what a row asks the device to sign, if anything.
func (p pendingIssuance) interaction() []byte {
	switch {
	case p.Prepared != nil:
		return p.Prepared.IxnRaw
	case p.Registry != nil:
		return p.Registry.IxnRaw
	case p.Delegation != nil:
		return p.Delegation.IxnRaw
	case p.Revocation != nil:
		return p.Revocation.IxnRaw
	}
	return nil
}

func grantKindNamed(schema string) *schemas.AssetGrant {
	switch schema {
	case schemas.AIAgentGrant.Schema.SAID:
		return schemas.AIAgentGrant
	case schemas.AIAgentGrantV11.Schema.SAID:
		return schemas.AIAgentGrantV11
	case schemas.AppGrant.Schema.SAID:
		return schemas.AppGrant
	case schemas.ControllerGrant.Schema.SAID:
		return schemas.ControllerGrant
	case schemas.ControllerGrantV11.Schema.SAID:
		return schemas.ControllerGrantV11
	}
	return nil
}

// errNeedsSignedRequest is a grant asked for, where the key is on another
// device, by a request that was not signed: there is nothing to show that
// device as the authority for it.
var errNeedsSignedRequest = errors.New("where the identity's key is on another device, a grant is asked for only by a signed request")

// mayWaitWithoutARequest says whether a grant may wait for the device that holds
// the key: only when a signed request is behind it. A grant with none is
// refused, because there is nothing to show that device as the authority for it.
func (s *CoreServer) mayWaitWithoutARequest(kind string, spec grantSpec) error {
	if spec.Request != nil {
		return nil
	}
	return errNeedsSignedRequest
}

// summaryOf is the one line shown, made from what the credential says.
func summaryOf(t *authorisation.ToSign) string {
	if t.Revokes {
		return "Withdraw " + grantNamed(t)
	}
	switch t.Kind {
	case "machine":
		return fmt.Sprintf("Let the machine %s (key %s) act for you", quoted(t.Name), t.KeyFingerprint)
	case "ai_agent", "app":
		noun := "AI agent"
		if t.Kind == "app" {
			noun = "app"
		}
		return fmt.Sprintf("Let the %s %s do: %s", noun, quoted(t.Name), allQuoted(t.Capabilities))
	case "delegation":
		return fmt.Sprintf("Approve the new identity %s (key %s), delegated from yours. It can do nothing until its grant is signed", t.Holder, t.KeyFingerprint)
	default:
		return "Make the registry this identity issues its grants into"
	}
}

// grantNamed is a grant in words, all read from the credential: its kind and
// name, a machine's key or what an AI agent or an app may do, and when it was
// issued, so that two grants of one name read differently.
func grantNamed(t *authorisation.ToSign) string {
	what := fmt.Sprintf("the grant to the machine %s (key %s)", quoted(t.Name), t.KeyFingerprint)
	if t.Kind != "machine" {
		noun := map[string]string{"ai_agent": "AI agent", "app": "app"}[t.Kind]
		what = fmt.Sprintf("the grant to the %s %s, which may do: %s", noun, quoted(t.Name), allQuoted(t.Capabilities))
	}
	if at, err := time.Parse(time.RFC3339, t.IssuedAt); err == nil {
		what += ", issued on " + at.UTC().Format("2 January 2006 at 15:04:05 UTC")
	}
	return what
}

// quoted is a word from a credential as a sentence shows it: in quotation marks,
// so that nothing in it reads as the sentence's own, and cut where it is long, so
// that what follows it is still seen.
func quoted(word string) string {
	all := []rune(word)
	n := min(len(all), 80)
	for utf8.RuneCountInString(strconv.Quote(string(all[:n]))) > 82 {
		n--
	}
	if n < len(all) {
		return fmt.Sprintf("%q and %d more characters", string(all[:n]), len(all)-n)
	}
	return strconv.Quote(word)
}

// allQuoted is a list of them, cut where it is long.
func allQuoted(words []string) string {
	if len(words) == 0 {
		return "nothing"
	}
	var out []string
	for _, w := range words[:min(len(words), 12)] {
		out = append(out, quoted(w))
	}
	if more := len(words) - len(out); more > 0 {
		return fmt.Sprintf("%s and %d more, not shown here", strings.Join(out, ", "), more)
	}
	return strings.Join(out, ", ")
}

// waitingRow is one row of what waits for the device that holds the key.
type waitingRow struct {
	ID      string
	Pending pendingIssuance
}

func (s *CoreServer) waitingRows() []waitingRow {
	rows, _ := s.waitingRowsOrWhyNot()
	return rows
}

// waitingRowsOrWhyNot is waitingRows for a caller that must tell "nothing
// waits" from "what waits could not be read". Where one row does not parse, the
// others come with the error.
func (s *CoreServer) waitingRowsOrWhyNot() ([]waitingRow, error) {
	rows, err := s.DataStore.ListPendingIssuances()
	if err != nil {
		return nil, err
	}
	var out []waitingRow
	var damaged error
	for id, body := range rows {
		var p pendingIssuance
		if err := json.Unmarshal([]byte(body), &p); err != nil {
			damaged = fmt.Errorf("what waits as %s does not read: %w", id, err)
			continue
		}
		out = append(out, waitingRow{ID: id, Pending: p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, damaged
}

// withdrawWaitingFor withdraws whatever waits for the device that holds the
// key on behalf of holder, but the rows except, and the request asking it to sign.
func (s *CoreServer) withdrawWaitingFor(holder string, except ...string) {
	if holder == "" {
		return
	}
	for _, row := range s.waitingRows() {
		if slices.Contains(except, row.ID) || row.Pending.Spec.Holder != holder || row.Pending.Closed != "" {
			continue
		}
		if row.Pending.interaction() == nil {
			_ = s.DataStore.DeletePendingIssuance(row.ID)
		} else {
			// Kept: the device may have signed it already, and if it has its
			// key log is this identity's, and is taken up here.
			row.Pending.Closed = "withdrawn"
			if body, err := json.Marshal(row.Pending); err == nil {
				_ = s.DataStore.SavePendingIssuance(row.ID, string(body))
			}
		}
		s.closeRequest(row.ID, SigningStatusRefused)
		log.Printf("[grants] the grant waiting for %s was withdrawn", holder)
	}
}

// errGrantSignature is a signature for a waiting grant that does not hold.
var errGrantSignature = errors.New("the signature does not hold for the identity's current key")

// fulfilLocks holds one lock per signing request, so two signatures for one
// request are not both acted on.
var fulfilLocks sync.Map

func lockFulfil(id string) func() {
	m, _ := fulfilLocks.LoadOrStore(id, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// completeWaiting acts on the signature the device that holds the key made
// over a waiting grant's, or registry's, interaction.
func (s *CoreServer) completeWaiting(req store.SigningRequest, signature string) error {
	unlock := lockFulfil(req.ID)
	defer unlock()
	s.takingUp.Store(req.ID, true)
	defer s.takingUp.Delete(req.ID)
	body, ok, err := s.DataStore.GetPendingIssuance(req.ID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("nothing waits for this signature")
	}
	var pending pendingIssuance
	if err := json.Unmarshal([]byte(body), &pending); err != nil {
		return err
	}
	if pending.Kind != signingKindRevocation && pending.Kind != signingKindDelegation {
		if err := s.mayWaitWithoutARequest(pending.Kind, pending.Spec); err != nil {
			return err
		}
	}
	// The signature is over the request's own payload, which is the
	// interaction kept: neither can have been swapped for the other's.
	payload, err := base64.StdEncoding.DecodeString(req.PayloadB64)
	if err != nil {
		return err
	}
	var kept []byte
	switch {
	case pending.Kind == signingKindGrant && pending.Prepared != nil:
		kept = pending.Prepared.IxnRaw
	case pending.Kind == signingKindRegistry && pending.Registry != nil:
		kept = pending.Registry.IxnRaw
	case pending.Kind == signingKindRevocation && pending.Revocation != nil:
		kept = pending.Revocation.IxnRaw
	case pending.Kind == signingKindDelegation && pending.Delegation != nil:
		kept = pending.Delegation.IxnRaw
	default:
		return fmt.Errorf("what waits is of no kind this agent completes")
	}
	if req.Kind != pending.Kind || string(payload) != string(kept) {
		return fmt.Errorf("the request asks to sign something other than what waits")
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil || identity.AID != pending.Spec.Issuer {
		return fmt.Errorf("what waits is not this identity's")
	}
	pub, err := login.DecodeVerkey(identity.PublicKey)
	if err != nil {
		return err
	}
	if ok, err := login.VerifyString(string(payload), signature, pub); err != nil || !ok {
		return errGrantSignature
	}
	if pending.Kind == signingKindRegistry {
		return s.completeRegistry(req.ID, pending, signature)
	}
	if pending.Kind == signingKindDelegation {
		return s.completeDelegation(req.ID, pending, signature)
	}
	if pending.Kind == signingKindRevocation {
		return s.completeRevocation(req.ID, pending, signature)
	}
	return s.completeGrant(req.ID, pending, signature)
}

// sameAsBuilt derives what the kept grant says from its own bytes and
// compares it with what it was built from.
func sameAsBuilt(pending pendingIssuance) (*authorisation.ToSign, error) {
	p := pending.Prepared
	shown, err := authorisation.WhatSigningGrants(p.IxnRaw, p.IssRaw, p.AcdcRaw)
	if err != nil {
		return nil, err
	}
	var acdc struct {
		S string                 `json:"s"`
		A map[string]interface{} `json:"a"`
	}
	if err := json.Unmarshal(p.AcdcRaw, &acdc); err != nil {
		return nil, err
	}
	if acdc.S != pending.Spec.Schema || shown.Holder != pending.Spec.Holder || shown.Issuer != pending.Spec.Issuer {
		return nil, fmt.Errorf("the grant kept is not the one built")
	}
	for k, want := range pending.Spec.Claims {
		if !sameJSONValue(acdc.A[k], want) {
			return nil, fmt.Errorf("the grant kept says other than it was built to (%s)", k)
		}
	}
	return shown, nil
}

func sameJSONValue(a, b interface{}) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// stillWhatItGrants checks that the machine or AI agent a waiting grant is
// for is still there, is still what the grant says, and has not been granted
// anything meanwhile.
func (s *CoreServer) stillWhatItGrants(kind *schemas.AssetGrant, shown *authorisation.ToSign) error {
	switch kind {
	case schemas.ControllerGrant, schemas.ControllerGrantV11:
		g, had, err := s.controllers().Get(shown.Holder)
		if err != nil || !had {
			return fmt.Errorf("the machine has been removed")
		}
		if live, why := g.Live(time.Now()); !live {
			return fmt.Errorf("the machine's authorisation no longer stands: %s", why)
		}
		// A grant waits for a machine that has none.
		if g.CredentialSAID != "" {
			return fmt.Errorf("the machine has been granted meanwhile")
		}
		if strings.TrimSpace(g.PublicKey) != shown.PublicKey || strings.TrimSpace(g.Label) != shown.Name ||
			string(g.Grade) != shown.Grade || g.Signer != shown.Signer || !sameMoment(shown.ValidUntil, g.ExpiresAt) {
			return fmt.Errorf("the machine is no longer what the grant says")
		}
	default:
		// Any other kind is an add-on's. Where no add-on here issues it, what
		// it is for is not here either, and it is refused as one whose holder
		// was removed is.
		g, ok := grantKind(kind)
		if !ok || g.StillWhatItGrants == nil {
			return fmt.Errorf("nothing here issues a grant of this kind, so what it is for is not here")
		}
		return g.StillWhatItGrants(s, shown)
	}
	return nil
}

func (s *CoreServer) completeGrant(requestID string, pending pendingIssuance, signature string) error {
	if grantKindNamed(pending.Spec.Schema) == nil {
		return fmt.Errorf("the waiting grant is of no kind this agent issues")
	}
	// Signed by the device that holds the key, it is in that device's key log
	// already, so it is taken up here whatever has changed since it was
	// asked for: in force if it still stands, otherwise withdrawn.
	err := s.adoptGrant(waitingRow{ID: requestID, Pending: pending}, signature)
	if errors.Is(err, drivers.ErrStalePreparation) {
		return s.askAfresh(requestID, pending, err)
	}
	if err != nil {
		if errors.Is(err, errSignedNotWanted) {
			s.witnessOwnLog()
		}
		// What was kept behind the grant (a withdrawal asked for while it
		// was still open) is built now that it is closed. Here, and not in
		// adoptGrant, which also runs inside an adoption pass: building can
		// issue, issuing adopts, and the pass's lock is not taken twice.
		s.askNext()
		return fmt.Errorf("the grant was not issued: %w", err)
	}
	s.witnessOwnLog()
	s.askNext()
	return nil
}

func (s *CoreServer) completeRegistry(requestID string, pending pendingIssuance, signature string) error {
	if _, err := authorisation.WhatSigningRegisters(pending.Registry.IxnRaw, pending.Registry.VcpRaw); err != nil {
		return err
	}
	// Taken up, the grant it was made for is kept again, and asked for in its turn.
	err := s.adoptRegistry(waitingRow{ID: requestID, Pending: pending}, signature)
	if errors.Is(err, drivers.ErrStalePreparation) {
		return s.askAfresh(requestID, pending, err)
	}
	if err != nil {
		return fmt.Errorf("the registry could not be appended: %w", err)
	}
	s.witnessOwnLog()
	s.askNext()
	return nil
}

// askAfresh asks again for what was signed on a key log that has moved on: it is
// kept in place of its row, and built again in its turn.
func (s *CoreServer) askAfresh(id string, p pendingIssuance, stale error) error {
	if err := s.keepToAsk(p, id); err != nil && !errors.Is(err, errAlreadyAsked) {
		return fmt.Errorf("%w, and it could not be kept to be built again: %v", stale, err)
	}
	s.askNext()
	return fmt.Errorf("%w; it is built again and asked for afresh", stale)
}

// grantArrived stops a machine or AI agent waiting for its grant.
func (s *CoreServer) grantArrived(kind *schemas.AssetGrant, spec grantSpec, said string) {
	switch kind {
	case schemas.ControllerGrant, schemas.ControllerGrantV11:
		s.grantsMu.Lock()
		defer s.grantsMu.Unlock()
		g, had, err := s.controllers().Get(spec.Holder)
		if err != nil || !had {
			log.Printf("[grants] machine %s was granted %s and is no longer paired", spec.Holder, said)
			return
		}
		g.CredentialSAID, g.CredentialPending = said, false
		if err := s.controllers().Put(g); err != nil {
			log.Printf("[grants] machine %s was granted %s and could not be marked so: %v", spec.Holder, said, err)
			return
		}
	default:
		if g, ok := grantKind(kind); ok && g.Arrived != nil {
			g.Arrived(s, spec.Holder, said)
		}
	}
}

// waitingStateOf says what has become of what waits for holder on the device
// that holds the key: waiting, refused or expired; "" when nothing does.
//
// A grant kept behind another interaction has no request of its own yet, and
// is waiting all the same: it is asked for as soon as what is ahead of it
// lands. That is where every grant made again while the key is elsewhere sits,
// behind the withdrawal of the grant it replaces, and where a second machine
// paired meanwhile sits too.
func (s *CoreServer) waitingStateOf(holder string) string {
	state, _ := s.waitingStateOfOrWhyNot(holder)
	return state
}

// waitingStateOfOrWhyNot is waitingStateOf for a caller that must tell "nothing
// waits" from "what waits could not be read". An error comes with no state.
func (s *CoreServer) waitingStateOfOrWhyNot(holder string) (string, error) {
	rows, notRead := s.waitingRowsOrWhyNot()
	for _, row := range rows {
		if row.Pending.Spec.Holder != holder || row.Pending.Closed != "" {
			continue
		}
		if row.Pending.Kind == waitingBehind {
			return SigningStatusPending, nil
		}
		req, err := s.DataStore.GetSigningRequest(row.ID)
		if err != nil {
			notRead = err
		}
		if err != nil || req == nil {
			continue
		}
		if req.Status == SigningStatusPending && req.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, req.ExpiresAt); err == nil && exp.Before(time.Now()) {
				return SigningStatusExpired, nil
			}
		}
		return req.Status, nil
	}
	return "", notRead
}

// queuedParts are the parts of a waiting grant the device that holds the key
// checks before it signs: the credential and its issuance event, or the
// registry's inception.
func (s *CoreServer) queuedParts(id string) map[string]string {
	body, ok, err := s.DataStore.GetPendingIssuance(id)
	if err != nil || !ok {
		return nil
	}
	var p pendingIssuance
	if json.Unmarshal([]byte(body), &p) != nil {
		return nil
	}
	switch {
	case p.Prepared != nil:
		return map[string]string{
			"credential_b64": base64.StdEncoding.EncodeToString(p.Prepared.AcdcRaw),
			"issuance_b64":   base64.StdEncoding.EncodeToString(p.Prepared.IssRaw),
		}
	case p.Registry != nil:
		return map[string]string{"registry_b64": base64.StdEncoding.EncodeToString(p.Registry.VcpRaw)}
	case p.Delegation != nil:
		return map[string]string{"delegated_inception_b64": base64.StdEncoding.EncodeToString(p.Delegation.DipRaw)}
	case p.Revocation != nil:
		return map[string]string{
			"credential_b64": base64.StdEncoding.EncodeToString(p.RevokedAcdc),
			"revocation_b64": base64.StdEncoding.EncodeToString(p.Revocation.RevRaw),
		}
	}
	return nil
}

// sameSubject reports whether two things kept for the device are about the
// same thing: the withdrawal of one credential, the approval of one asset, or a
// grant to one holder.
func sameSubject(a, b pendingIssuance) bool {
	if a.Kind == withdrawalRefusedKind || b.Kind == withdrawalRefusedKind {
		return false
	}
	if a.Revokes != "" || b.Revokes != "" {
		return a.Revokes == b.Revokes
	}
	if a.AssetID != "" || b.AssetID != "" {
		return a.AssetID == b.AssetID
	}
	return a.Spec.Holder != "" && a.Spec.Holder == b.Spec.Holder
}
