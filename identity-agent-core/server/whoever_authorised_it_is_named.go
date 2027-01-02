package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"identity-agent-core/authorisation"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// Whoever authorised a credential is named in it.
//
// An AI agent's grant and the credential that makes a machine its body carry
// the request that authorised them, exactly as it was signed, with its body,
// and what it named as the thing it acts on. A request a machine made for a
// signer also carries an edge to that machine's Controller Grant, which names
// the signer and is anchored in the identity's key log. authorisation.Check is
// the rule anybody applies to them later; this Identity Agent applies it to
// each one it issues, and withdraws one that fails.
//
// What this shows, and what it does not. The Controller Grant is issued by
// this Identity Agent, on the word of the device that paired the machine; an
// Identity Agent run by someone who controls it could issue one to a key of
// its own. What cannot be made up afterwards is the machine's own signature
// over the request: it shows that the holder of that machine key asked for
// exactly this, at that time, under a grant the identity's key log shows was
// issued and not yet revoked.
//
// A request made with the identity's own key carries that signature instead.
// One made on the device that holds the key, with no signature, carries none:
// the issuer is the authority, and authorisation.Check says so rather than
// reporting it checked.

// authorityOf is who authorised r, read before the handler reads the body.
// For a machine's request it also holds the machine's grant against being
// revoked, re-issued or replaced until release is called, so a credential is
// never issued on a grant withdrawn while it was being issued.
func (s *CoreServer) authorityOf(r *http.Request) (coretypes.Authority, func(), error) {
	release := func() {}
	body, err := readSignedBody(r)
	if err != nil {
		return coretypes.Authority{}, release, err
	}
	// Run on the owner's consent from their own device (ADR-094): the owner
	// authorised it, and what is kept is what they signed, the IA-CONSENT-V1
	// string, which names the Ask they were shown as well as the request.
	// Asked first: such a request carries no controller and no owner header,
	// and must never be named as anybody else's.
	if s.theGateRanThisOnTheOwnersConsent(r) {
		proof, _ := ownerConsentProofOf(r)
		return coretypes.Authority{Request: &coretypes.SignedRequest{
			Kind: "owner", Signer: proof.Owner, Signed: proof.Signed, Signature: proof.Signature,
			SignaturePostQuantum: proof.SignaturePQ, Body: string(body),
		}}, release, nil
	}
	if grant, ok := TheControllerThatAsked(r); ok {
		s.grantsMu.RLock()
		release = s.grantsMu.RUnlock
		current, err := s.theStandingGrantOf(grant.ControllerAID, time.Now().UTC())
		if err != nil {
			release()
			return coretypes.Authority{}, func() {}, err
		}
		signed, sig, err := s.theRequestAsSigned(r, grant)
		if err != nil {
			release()
			return coretypes.Authority{}, func() {}, err
		}
		return coretypes.Authority{
			ControllerGrant:       current.CredentialSAID,
			ControllerGrantSchema: s.schemaOfCredential(current.CredentialSAID),
			Request:               &coretypes.SignedRequest{Kind: "controller", Signer: grant.ControllerAID, Signed: signed, Signature: sig, Body: string(body)},
		}, release, nil
	}
	// Admitted by the identity's own key, the request kept as it was signed.
	if sig := strings.TrimSpace(r.Header.Get(headerOwnerSig)); sig != "" {
		owner := ""
		if oa, err := s.ownerAuthority(); err == nil && oa != nil {
			owner = oa.AID
		}
		stamp := strings.TrimSpace(r.Header.Get(headerOwnerTimestamp))
		return coretypes.Authority{Request: &coretypes.SignedRequest{
			Kind: "owner", Signer: owner, Signature: sig, Body: string(body),
			SignaturePostQuantum: strings.TrimSpace(r.Header.Get(headerOwnerSigPostQuantum)),
			Signed: canonicalOwnerRequest(strings.TrimSpace(r.Header.Get(headerOwnerFor)),
				r.Method, r.URL.Path, stamp, body),
		}}, release, nil
	}
	return coretypes.Authority{}, release, nil
}

// thisMachinesGrantStands is whether what a machine asks can rest on its
// grant: the one check authorityOf applies before a machine's request
// authorises anything, and what the machine is told about itself
// (handleWhoThisAgentIs), so it learns it can no longer act before it tries.
//
// It is the gate's check (theGrantDoesNotStand) and more: a grant that cannot
// be shown to stand, as well as one shown not to.
func (s *CoreServer) thisMachinesGrantStands(current ControllerGrant) error {
	if err := s.theGrantDoesNotStand(current); err != nil {
		return err
	}
	// A mark that the grant waits for another device is believed only
	// where the key really is elsewhere.
	if current.CredentialSAID == "" && (!current.CredentialPending || !s.keyIsElsewhere()) {
		return fmt.Errorf("this machine was paired before machines were given grants, and needs the owner's approval before what it asks for can rest on it")
	}
	if current.CredentialSAID == "" {
		return nil
	}
	// The row was held to its grant by theGrantDoesNotStand.
	return s.grantStillStands(current.CredentialSAID)
}

// theStandingGrantOf is a machine's row as it is now, where its grant stands:
// read again rather than taken from when the request came in, and its expiry
// checked again, since a borrowed machine's grant may have ended since. Gone,
// unreadable, expired or not standing refuses. Callers that act on the grant
// hold grantsMu while they do.
func (s *CoreServer) theStandingGrantOf(aid string, now time.Time) (ControllerGrant, error) {
	current, had, err := s.controllers().Get(aid)
	switch {
	case err != nil:
		return ControllerGrant{}, aGrantNotRead{fmt.Errorf("this machine's grant could not be read: %w", err), err}
	case !had:
		return ControllerGrant{}, fmt.Errorf("this machine's grant has been removed")
	}
	if live, why := current.Live(now); !live {
		return ControllerGrant{}, errors.New(why)
	}
	if err := s.thisMachinesGrantStands(current); err != nil {
		return ControllerGrant{}, err
	}
	return current, nil
}

// grantsOnceIssuedTo are the Controller Grants this Identity Agent ever issued
// to the machine, under any schema version still honoured and in any state,
// newest first. A machine once granted whose row names no grant has lost it,
// and is not taken for one paired before machines were given grants. An error
// means the credentials could not be read, which the caller refuses on.
func (s *CoreServer) grantsOnceIssuedTo(aid string) ([]store.CredentialRecord, error) {
	return s.credentialsOfAnyHeldByOrWhyNot(aid, []string{
		schemas.ControllerGrant.Schema.SAID, schemas.ControllerGrantV11.Schema.SAID,
	}, "", false)
}

// theRequestAsSigned is the string a controller signed for r and its
// signature, rebuilt as of the moment it was signed, so what is kept is exactly
// what the signature covers whatever has expired since.
func (s *CoreServer) theRequestAsSigned(r *http.Request, grant ControllerGrant) (string, string, error) {
	stamp := strings.TrimSpace(r.Header.Get(headerControllerTimestamp))
	at, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return "", "", err
	}
	signed, _, err := s.theStringThisMachineSigned(r, grant.ControllerAID, stamp, at.UTC())
	if err != nil {
		return "", "", err
	}
	return signed, strings.TrimSpace(r.Header.Get(headerControllerSig)), nil
}

// grantStillStands refuses a Controller Grant that has been revoked.
func (s *CoreServer) grantStillStands(said string) error {
	if s.DataStore == nil {
		return fmt.Errorf("this machine's grant is not on record")
	}
	rec, err := s.DataStore.GetCredential(said)
	if err != nil {
		return aGrantNotRead{fmt.Errorf("this machine's grant could not be read: %w", err), err}
	}
	if rec == nil {
		return fmt.Errorf("this machine's grant is not on record")
	}
	if rec.Status != "issued" {
		return fmt.Errorf("this machine's grant has been withdrawn")
	}
	_, status, err := s.credentialLog(rec.RegistrySAID, said)
	if errors.As(err, new(aGrantNotRead)) {
		return aGrantNotRead{fmt.Errorf("whether this machine's grant is in force in the registry could not be read: %w", err), err}
	}
	if err != nil || status != keri.StatusIssued {
		return fmt.Errorf("this machine's grant is not in force in the registry")
	}
	return nil
}

// nameAuthority writes the authority into a credential about to be issued: an edge to
// the Controller Grant, and the signed request and what it named among its
// attributes. A schema that admits neither is left as it is.
func nameAuthority(a coretypes.Authority, kind *schemas.AssetGrant, claims map[string]interface{}) map[string]interface{} {
	if !kind.HasEdges() {
		return nil
	}
	if a.About != "" {
		claims["about"] = a.About
	}
	if a.Request != nil {
		// What was asked for, not the body: the credential is public, and a
		// body can carry a system prompt, a model's address or a stored key's
		// name. The body is kept with this Identity Agent's record.
		asked, err := authorisation.Asked(a.Request.Body)
		if err != nil {
			asked = map[string]json.RawMessage{}
		}
		claims["request"] = map[string]interface{}{
			"kind": a.Request.Kind, "signer": a.Request.Signer, "signed": a.Request.Signed,
			"signature": a.Request.Signature, "asked": asked,
		}
	}
	// A request an AI agent's body made rests on its creator's grant, not on a
	// Controller Grant: the edge names that, in the schema it has.
	if a.Request != nil && a.Request.Kind == authorisation.KindAIAgentBody {
		if a.CreatorGrant == "" || a.CreatorGrantSchema == "" {
			return nil // nothing to name; authorisation.Check refuses it
		}
		return map[string]interface{}{
			"authorised_by": map[string]interface{}{"n": a.CreatorGrant, "s": a.CreatorGrantSchema},
		}
	}
	if a.ControllerGrant == "" {
		return nil
	}
	return map[string]interface{}{
		"authorised_by": map[string]interface{}{"n": a.ControllerGrant, "s": edgeSchema(a.ControllerGrantSchema)},
	}
}

// checkAuthorisation applies authorisation.Check to a credential just issued.
func (s *CoreServer) checkAuthorisation(said string, by coretypes.Authority) error {
	if by.Request == nil {
		return nil
	}
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil {
		return fmt.Errorf("the credential is not on record")
	}
	acdc, err := base64.StdEncoding.DecodeString(rec.AcdcJson)
	if err != nil {
		return err
	}
	return s.checkAuthorisationOf(acdc, rec.IssuerAID, rec.RegistrySAID, said, by)
}

// checkAuthorisationOf checks a credential against the request it carries.
// Given where it was issued (registry and said), the order of issue and
// revocation is read from where each is anchored in the issuer's key log;
// without them, for a credential built and not yet appended, from the times
// the grant's log states.
func (s *CoreServer) checkAuthorisationOf(acdc []byte, issuer, registry, said string, by coretypes.Authority) error {
	if by.Request == nil {
		return nil
	}
	in := authorisation.Input{Credential: acdc, Body: by.Request.Body, HaveBody: true, Asset: s.expectedAsset}
	if said != "" {
		// The issuer's key log and this credential's own log, so the order of
		// issue and revocation is read from where each is anchored.
		if events, err := s.DataStore.GetEvents(issuer); err == nil {
			for _, ev := range events {
				if raw, err := base64.StdEncoding.DecodeString(ev.RawBytesB64); err == nil && len(raw) > 0 {
					in.IssuerKEL = append(in.IssuerKEL, raw)
				}
			}
		}
		if own, _, err := s.credentialLog(registry, said); err == nil {
			for _, ev := range own {
				raw, _ := base64.StdEncoding.DecodeString(ev)
				in.CredentialLog = append(in.CredentialLog, raw)
			}
		}
	}
	switch by.Request.Kind {
	case "controller":
		if by.ControllerGrant == "" {
			return nil // waiting for the device that holds the key; nothing to name
		}
		grant, err := s.DataStore.GetCredential(by.ControllerGrant)
		if err != nil || grant == nil {
			return fmt.Errorf("the machine's grant is not on record")
		}
		if in.Grant, err = base64.StdEncoding.DecodeString(grant.AcdcJson); err != nil {
			return err
		}
		events, _, err := s.credentialLog(grant.RegistrySAID, grant.SAID)
		if err != nil {
			return err
		}
		for _, ev := range events {
			raw, _ := base64.StdEncoding.DecodeString(ev)
			in.GrantLog = append(in.GrantLog, raw)
		}
	case authorisation.KindAIAgentBody:
		// The creator's grant (which must hold agent.create) and its body
		// credential, each with the log that shows whether it stood.
		grant, err := s.DataStore.GetCredential(by.CreatorGrant)
		if err != nil || grant == nil {
			return fmt.Errorf("the creator's grant is not on record")
		}
		if in.Grant, in.GrantLog, err = s.credentialAndLog(grant); err != nil {
			return err
		}
		body, err := s.DataStore.GetCredential(by.CreatorBody)
		if err != nil || body == nil {
			return fmt.Errorf("the creator's body credential is not on record")
		}
		if in.CreatorBody, in.CreatorBodyLog, err = s.credentialAndLog(body); err != nil {
			return err
		}
	case "owner":
		// An owner's request names no owner and is the only owner's; a consent
		// (ADR-094) names the owner who signed it, whose key is the one that
		// must have signed, however many owners the log names.
		claimed := ""
		if strings.HasPrefix(by.Request.Signed, ownerConsentForm+"\n") {
			if claimed = by.Request.Signer; claimed == "" {
				return fmt.Errorf("the kept consent names no owner")
			}
		}
		oa, err := s.ownerAuthorityFor(claimed)
		if err != nil || oa == nil {
			return fmt.Errorf("the identity's owner is not known")
		}
		if claimed != "" && oa.AID != claimed {
			return fmt.Errorf("the kept consent is signed by somebody who is not this Identity Agent's owner")
		}
		in.OwnerKey = oa.PublicKey
		// An owner at stage two signed with both keys, and the record holds both.
		pqKey, at, err := s.ownerPostQuantumKey(oa)
		if err != nil {
			return err
		}
		if pqKey != "" {
			if err := thePostQuantumSignatureOver(by.Request.SignaturePostQuantum, pqKey, at, by.Request.Signed); err != nil {
				return fmt.Errorf("the kept request: %w", err)
			}
		}
	}
	// Asked for by a signed request, the credential must carry it: one that
	// carries none rests on nothing that asked for it.
	if err := authorisation.Check(in); err != nil {
		if errors.Is(err, authorisation.ErrNoRequest) {
			return fmt.Errorf("the credential does not carry the request that asked for it")
		}
		return err
	}
	return nil
}

// credentialAndLog is a credential as issued and its transaction log, in order.
func (s *CoreServer) credentialAndLog(rec *store.CredentialRecord) ([]byte, [][]byte, error) {
	acdc, err := base64.StdEncoding.DecodeString(rec.AcdcJson)
	if err != nil {
		return nil, nil, err
	}
	events, _, err := s.credentialLog(rec.RegistrySAID, rec.SAID)
	if err != nil {
		return nil, nil, err
	}
	var log [][]byte
	for _, ev := range events {
		raw, _ := base64.StdEncoding.DecodeString(ev)
		log = append(log, raw)
	}
	return acdc, log, nil
}

// expectedAsset is the asset an authorising request's path names, from the
// same asset store the routes that serve it look in. An asset it does not hold
// is not known, and a body approval for it is refused.
func (s *CoreServer) expectedAsset(id, _ string) (authorisation.ExpectedAsset, bool) {
	if s.assetHandler == nil || s.assetHandler.Store == nil {
		return authorisation.ExpectedAsset{}, false
	}
	a, ok, err := s.assetHandler.Store.GetAsset(id)
	if err != nil {
		// Unreadable is not "not held", but either way no approval is accepted.
		log.Printf("[identity-agent-core] asset %s cannot be looked up, the asset store is unreadable: %v", id, err)
		return authorisation.ExpectedAsset{}, false
	}
	if !ok {
		return authorisation.ExpectedAsset{}, false
	}
	return authorisation.ExpectedAsset{PairwiseAID: a.PairwiseAID, Kind: a.AssetType}, true
}

// issuedUnderFirstVersionTooLate reports whether rec is an AI agent grant or
// body credential issued under the first version of the template after this
// Identity Agent began issuing the version that names who authorised it. Such a
// credential could only have been issued to avoid naming anybody, and is not
// honoured. One issued before is. While it can't be read when that began, none is.
func (s *CoreServer) issuedUnderFirstVersionTooLate(rec *store.CredentialRecord) bool {
	if rec == nil || (rec.SchemaSAID != schemas.AIAgentGrantV1.Schema.SAID && rec.SchemaSAID != schemas.AIAgentBodyV1.Schema.SAID) {
		return false
	}
	since, ok, err := s.firstEdgedIssuance()
	if err != nil {
		log.Printf("[identity-agent-core] credential %s names nobody who authorised it, and is not honoured while the credentials can't be read: %v", rec.SAID, err)
		return true
	}
	if !ok {
		return false
	}
	return issuedAt(*rec).After(since)
}

// isEdgedAssetSchema reports whether a schema is a grant or body of an AI agent
// or an app in the version that names who authorised it. An app has only that
// version (ADR-045, Amendment 1).
func isEdgedAssetSchema(schema string) bool {
	switch schema {
	case schemas.AIAgentGrant.Schema.SAID, schemas.AIAgentGrantV11.Schema.SAID, schemas.AIAgentBody.Schema.SAID,
		schemas.AppGrant.Schema.SAID, schemas.AppBody.Schema.SAID:
		return true
	}
	return false
}

// firstEdgedIssuance is when this Identity Agent first issued an AI agent
// or app grant or body credential under the version that names who authorised it.
// Found once and remembered: it never moves.
func (s *CoreServer) firstEdgedIssuance() (time.Time, bool, error) {
	if t, ok := s.edgesSince.Load().(time.Time); ok {
		return t, true, nil
	}
	creds, err := s.DataStore.GetCredentials()
	if err != nil {
		return time.Time{}, false, err
	}
	var first time.Time
	logs := map[string]*issuersKeyLog{}
	for _, c := range creds {
		if !isEdgedAssetSchema(c.SchemaSAID) {
			continue
		}
		if t := issuedAt(c); !t.IsZero() && (first.IsZero() || t.Before(first)) && !s.wasNeverIssued(c, logs) {
			first = t
		}
	}
	if first.IsZero() {
		return time.Time{}, false, nil
	}
	s.edgesSince.Store(first)
	return first, true, nil
}

// errKeyElsewhere is an identity whose key this Identity Agent does not hold.
var errKeyElsewhere = errors.New("the identity's key is held on another device")

// grantController records that a machine may act for this identity, with its
// Controller Grant anchored in the identity's key log. The grant becomes
// visible only once its credential is issued, so nothing the machine asks for
// meanwhile can be issued without an edge. A grant it replaces has its
// credential withdrawn; if that cannot be done the new credential is withdrawn
// instead and nothing changes, so a machine never has two grants in force.
//
// Where the identity's key is held on another device, the grant is recorded
// with its credential pending on that device, and nothing is written into the
// key log here.
func (s *CoreServer) grantController(g ControllerGrant, now time.Time, by coretypes.Authority) (ControllerGrant, error) {
	s.grantsMu.Lock()
	defer s.grantsMu.Unlock()
	checked, err := s.controllers().Check(g, now)
	if err != nil {
		return ControllerGrant{}, err
	}
	if len(checked.ApprovalNote) > approvalNoteMaxChars {
		return ControllerGrant{}, errNoteTooLong
	}
	before, had, err := s.controllers().Get(checked.ControllerAID)
	if err != nil {
		return ControllerGrant{}, err
	}
	if checked.ApprovalNote == "" {
		if checked, err = s.onlyRenews(before, had, checked, now); err != nil {
			return ControllerGrant{}, err
		}
	}
	// The signer a machine speaks as is one of this identity's active
	// signers, whether the owner named it or it was settled for them.
	if checked.Signer != "" && !s.isActiveSigner(checked.Signer) {
		return ControllerGrant{}, fmt.Errorf("%s is not an active signer of this identity", checked.Signer)
	}
	// A machine already granted, re-granted where the key is on another
	// device: its current grant stops being in force here now, and its
	// withdrawal is asked of that device ahead of the new grant, which waits
	// behind it.
	if had && before.CredentialSAID != "" {
		s.markGaveBack(before.CredentialSAID, false) // the owner replaces it
		switch err := s.keyCanSign(); {
		case errors.Is(err, errKeyElsewhere):
			rec, gerr := s.DataStore.GetCredential(before.CredentialSAID)
			if gerr != nil || rec == nil {
				return ControllerGrant{}, fmt.Errorf("this machine's current grant %s is not on record", before.CredentialSAID)
			}
			if _, _, werr := s.withdrawCredential(rec); werr != nil {
				return ControllerGrant{}, fmt.Errorf("this machine's current grant could not be withdrawn: %w", werr)
			}
			before.CredentialSAID = ""
		case err != nil:
			return ControllerGrant{}, err
		}
	}
	by.About = checked.ControllerAID
	said, err := s.issueControllerGrant(checked, by)
	if errors.Is(err, errKeyElsewhere) {
		checked.CredentialPending = true
		if err := s.controllers().Put(checked); err != nil {
			return ControllerGrant{}, err
		}
		return checked, nil
	}
	if err != nil {
		return ControllerGrant{}, fmt.Errorf("the machine's grant could not be anchored, so it was not granted: %w", err)
	}
	if had && before.CredentialSAID != "" && before.CredentialSAID != said {
		if err := s.withdrawControllerGrant(before.CredentialSAID); err != nil {
			s.withdrawOrSay(said)
			return ControllerGrant{}, fmt.Errorf("the machine's earlier grant could not be withdrawn, so it was not re-granted: %w", err)
		}
	}
	checked.CredentialSAID = said
	if err := s.controllers().Put(checked); err != nil {
		s.withdrawOrSay(said)
		return ControllerGrant{}, err
	}
	return checked, nil
}

// schemaOfCredential is the schema a credential on record was issued under, or
// empty when it is not on record.
func (s *CoreServer) schemaOfCredential(said string) string {
	if said == "" {
		return ""
	}
	if rec, err := s.DataStore.GetCredential(said); err == nil && rec != nil {
		return rec.SchemaSAID
	}
	return ""
}

// issueControllerGrant issues the credential for a grant.
func (s *CoreServer) issueControllerGrant(g ControllerGrant, by coretypes.Authority) (string, error) {
	if s.DataStore == nil || s.KeriDriver == nil {
		return "", fmt.Errorf("this Identity Agent has no key log to anchor the grant in")
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return "", fmt.Errorf("this Identity Agent has no identity to grant for")
	}
	// Issuing writes an interaction into the identity's key log, which only
	// the holder of its key may sign: where that is another device, the grant
	// is built here and waits for it (issueAssetCredential).
	claims := map[string]interface{}{
		"name": g.Label, "label": g.Label, "public_key": g.PublicKey, "grade": string(g.Grade),
	}
	if g.Signer != "" {
		claims["signer"] = g.Signer
	}
	expiry := ""
	if !g.ExpiresAt.IsZero() {
		expiry = g.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return s.issueAssetCredential(schemas.ControllerGrant, g.ControllerAID, identity.AID, claims, expiry, by)
}

// revokeController takes a machine's authorisation away, and withdraws its
// Controller Grant. The machine stops at once whatever happens to the
// withdrawal: someone removing a stolen laptop must never be told to wait for
// a key log.
func (s *CoreServer) revokeController(aid string) error {
	_, err := s.revokeControllerIf(aid, nil)
	return err
}

// revokeControllerIf is revokeController where mayEnd, asked of the grant as it
// is once nothing else can change it, refuses nothing. Where it refuses, or the
// machine is not on the list, nothing is touched. Nil asks nothing, and is the owner's
// removal; with mayEnd it is the machine itself that ends its grant. It reports whether
// the machine was on the list and was taken off it.
func (s *CoreServer) revokeControllerIf(aid string, mayEnd func(ControllerGrant) error) (bool, error) {
	defer s.controllers().forgetSeenOfTheRemoved() // last, once every lock is let go
	s.grantsMu.Lock()
	defer s.grantsMu.Unlock()
	g, had, err := s.controllers().Get(aid)
	if mayEnd != nil {
		if err != nil || !had {
			return false, err
		}
		if err := mayEnd(g); err != nil {
			return false, err
		}
	}
	// A grant waiting for the device that holds the key is withdrawn with
	// the machine, so signing it later grants nothing. Before the lock is let
	// go, so that one made for the machine since is not taken for it.
	defer s.withdrawWaitingFor(aid)
	if err != nil {
		return false, err
	}
	// Before it is taken off the list, so that a stop in between leaves the grant in
	// force and marked, never withdrawn in the wrong words.
	s.markGaveBack(g.CredentialSAID, mayEnd != nil)
	if err := s.controllers().Revoke(aid); err != nil {
		s.markGaveBack(g.CredentialSAID, false)
		return false, err
	}
	s.EventHub.AskAgain()
	if had && g.CredentialSAID != "" {
		s.withdrawOrSay(g.CredentialSAID)
		s.forgetTheRemovalOnceMarked(g.CredentialSAID)
	}
	return had, nil
}

// withdrawTheGrantsOfRetiredAppBackEnds takes away, once, every machine that
// was granted as an app's back end (ControllerGrant.AppAsset, the path before
// an app's back end signed as the app, ADR-072 section 4). ControllerGrant.Live
// already refuses them, but the Controller Grant 1.2.0 credential each one was
// issued stays unrevoked in the registry until it is withdrawn, so anyone who
// checks it would still find it in force. It is revokeController that does it:
// the row goes, so the next start finds none, and the credential is withdrawn
// (or, where the key is on another device, queued for it) as for any machine
// removed by its owner. It returns how many it took away.
func (s *CoreServer) withdrawTheGrantsOfRetiredAppBackEnds() int {
	all, err := s.controllers().All()
	if err != nil {
		log.Printf("[controller] machines granted as an app's back end could not be looked for: %v", err)
		return 0
	}
	n := 0
	for _, g := range all {
		if g.AppAsset == "" {
			continue
		}
		if err := s.revokeController(g.ControllerAID); err != nil {
			log.Printf("[controller] the grant of %s, a machine granted as an app's back end, was not withdrawn: %v", g.ControllerAID, err)
			continue
		}
		log.Printf("[controller] withdrew the grant of %s, a machine granted as the back end of app %s: an app's back end now signs as the app", g.ControllerAID, g.AppAsset)
		n++
	}
	return n
}

// bindSigner records which signer a machine acts as, re-issuing its Controller
// Grant to say so. The new credential is issued and the old one withdrawn
// before anything is recorded; if either fails nothing changes and the next
// attempt starts again.
func (s *CoreServer) bindSigner(aid, signer string) (ControllerGrant, error) {
	s.grantsMu.Lock()
	defer s.grantsMu.Unlock()
	g, had, err := s.controllers().Get(aid)
	if err != nil {
		return ControllerGrant{}, err
	}
	if !had {
		return ControllerGrant{}, fmt.Errorf("no such machine")
	}
	if g.Signer != "" {
		return g, nil
	}
	bound := g
	bound.Signer = signer
	if g.CredentialSAID != "" {
		if err := s.keyCanSign(); err != nil {
			return g, fmt.Errorf("%w, and this machine's grant could not be re-issued to name its signer", err)
		}
	}
	if g.CredentialSAID != "" {
		// Re-issued from what the grant says, never from a row changed since.
		if err := s.rowIsItsGrant(g); err != nil {
			return g, err
		}
		said, err := s.issueControllerGrant(bound, coretypes.Authority{About: bound.ControllerAID})
		if err != nil {
			return g, fmt.Errorf("the machine's grant could not be re-issued to name its signer: %w", err)
		}
		defer s.issuesTheGrantAgain(aid)()
		if err := s.withdrawControllerGrant(g.CredentialSAID); err != nil {
			s.withdrawOrSay(said)
			return g, fmt.Errorf("the machine's grant could not be withdrawn to name its signer: %w", err)
		}
		bound.CredentialSAID = said
	}
	if err := s.controllers().Put(bound); err != nil {
		if bound.CredentialSAID != g.CredentialSAID {
			s.withdrawOrSay(bound.CredentialSAID)
		}
		return g, err
	}
	return bound, nil
}

// withdrawControllerGrant revokes a Controller Grant credential in the
// registry and marks it revoked.
func (s *CoreServer) withdrawControllerGrant(said string) error {
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil {
		return fmt.Errorf("grant credential %s is not on record", said)
	}
	_, _, err = s.withdrawCredential(rec)
	return err
}

// withdrawOrSay withdraws a Controller Grant credential, saying so when it
// cannot, and marks it unusable here whatever the registry says.
func (s *CoreServer) withdrawOrSay(said string) {
	if err := s.withdrawControllerGrant(said); err != nil {
		log.Printf("[controller] grant credential %s: its revocation was not recorded in the registry: %v", said, err)
		// Not in force here either way; where the key is on another device it
		// stays withdrawing, which says so, rather than reading as revoked, and
		// is asked for on the next tick (askAgainForWithdrawals).
		rec, _ := s.DataStore.GetCredential(said)
		if rec == nil || rec.Status != credentialStatusWithdrawing {
			_ = s.DataStore.UpdateCredentialStatus(said, "revoked")
		}
	}
}

// rowIsItsGrant checks a machine's row against the grant credential it holds:
// the same machine, key, label and grade. The row is a file; the grant is what
// the identity signed, and a row that no longer says what was granted is not
// acted on or re-issued from.
func (s *CoreServer) rowIsItsGrant(g ControllerGrant) error {
	rec, err := s.DataStore.GetCredential(g.CredentialSAID)
	if err != nil {
		return aGrantNotRead{fmt.Errorf("this machine's grant could not be read: %w", err), err}
	}
	if rec == nil {
		return fmt.Errorf("this machine's grant is not on record")
	}
	raw, err := base64.StdEncoding.DecodeString(rec.AcdcJson)
	if err != nil {
		return fmt.Errorf("this machine's grant is unreadable")
	}
	var acdc struct {
		A map[string]interface{} `json:"a"`
	}
	if json.Unmarshal(raw, &acdc) != nil || acdc.A == nil {
		return fmt.Errorf("this machine's grant is unreadable")
	}
	str := func(k string) string { v, _ := acdc.A[k].(string); return strings.TrimSpace(v) }
	if str("i") != g.ControllerAID || str("public_key") != strings.TrimSpace(g.PublicKey) ||
		str("grade") != string(g.Grade) || str("label") != strings.TrimSpace(g.Label) || str("signer") != g.Signer {
		return fmt.Errorf("this machine's record no longer says what its grant does")
	}
	if !sameMoment(str("valid_until"), g.ExpiresAt) {
		return fmt.Errorf("this machine's record no longer says when its grant ends")
	}
	return nil
}

// Machines paired, and AI agents provisioned, before every one of them was
// given a grant have none, and are never given one from what a file says:
// each waits for the owner's approval, given the ordinary way. A machine is
// approved by granting it again (POST /api/controllers), an AI agent by
// setting its capabilities (PUT /api/mcp/agents/{id}/capabilities); each
// carries the owner's request into the grant, and the grant is checked
// against it like any other.
//
// handleGrantsAwaitingApproval lists them, so an app can ask the owner.
func (s *CoreServer) handleGrantsAwaitingApproval(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	keyHere := !s.keyIsElsewhere()
	machines := []map[string]any{}
	if all, err := s.controllers().All(); err == nil {
		for _, g := range all {
			if g.CredentialSAID != "" {
				continue
			}
			if live, _ := g.Live(now); !live {
				continue
			}
			m := s.onTheWire(g, now)
			// A mark that the grant waits for another device is believed only
			// where the key really is elsewhere.
			what := s.awaitingFor(g.ControllerAID, g.CredentialPending && !keyHere)
			if strings.HasSuffix(what, "ask again") {
				what += " with a new code from that machine"
			}
			m["awaiting"] = what
			machines = append(machines, m)
		}
	}
	// What waits for a grant an add-on issues, under its key. AI agents are
	// always listed, as none where no add-on here makes them.
	out := map[string]any{"machines": machines, "agents": []map[string]any{}}
	for _, a := range registeredAddons() {
		for _, g := range a.GrantKinds {
			if g.Awaiting != nil && g.AwaitingKey != "" {
				out[g.AwaitingKey] = g.Awaiting(s)
			}
		}
	}
	for k, v := range s.keyLogReport() {
		out[k] = v
	}
	writeJSON(w, out)
}

// awaitingWhat says what a grant is waiting for: the owner's approval, or,
// once approved where the key is elsewhere, the device that holds it.
func awaitingWhat(pending bool) string {
	if pending {
		return "the device that holds the identity's key"
	}
	return "the owner's approval"
}

// awaitingFor is what holder's grant waits for, saying so when the device
// that holds the key refused it, or it waited too long, so the owner asks
// again.
func (s *CoreServer) awaitingFor(holder string, pending bool) string {
	if !pending {
		return awaitingWhat(false)
	}
	switch s.waitingStateOf(holder) {
	case SigningStatusPending:
		return awaitingWhat(true) + s.theRemovalAskedFirst()
	case SigningStatusRefused:
		return "the device that holds the identity's key refused it: ask again"
	case SigningStatusExpired:
		return "the device that holds the identity's key did not sign it in time and it expired: ask again"
	}
	return awaitingWhat(true)
}

// theRemovalAskedFirst says which removal is before the device that holds the key,
// if one is: nothing else is asked for until the owner answers it.
func (s *CoreServer) theRemovalAskedFirst() string {
	for _, row := range s.waitingRows() {
		if shown, err := authorisation.WhatIsGranted(row.Pending.RevokedAcdc); err == nil && s.stillAsked(row) {
			return fmt.Sprintf(". Say yes or no to the removal of %s first.", quoted(shown.Name))
		}
	}
	return ""
}

// awaitingPhrase is the same, as it is said of an AI agent.
func awaitingPhrase(pending bool) string {
	if pending {
		return "waiting for its grant to be signed on the device that holds the identity's key"
	}
	return "awaiting the owner's approval"
}

// sameMoment reports whether a grant's stated end and a record's are the same
// time, both absent counting as the same.
func sameMoment(stated string, at time.Time) bool {
	if stated == "" || at.IsZero() {
		return stated == "" && at.IsZero()
	}
	t, err := time.Parse(time.RFC3339, stated)
	return err == nil && t.Equal(at)
}

// isActiveSigner reports whether aid is one of this identity's active signers.
func (s *CoreServer) isActiveSigner(aid string) bool {
	for _, p := range s.signers() {
		if p.AID == aid {
			return true
		}
	}
	return false
}

func nonNilConstraints(c map[string]interface{}) map[string]interface{} {
	if c == nil {
		return map[string]interface{}{}
	}
	return c
}

// signers are the people who sign for the organisation: every active signer
// on its roster, and its owner. The owner counts whether or not founding put
// them on the roster, because the organisation's own key log names them, which
// is the strongest proof of a person it has. Their standing says which, so the
// record shows what the proof is.
func (s *CoreServer) signers() []coretypes.Signer {
	var out []coretypes.Signer
	seen := map[string]bool{}
	if s.assetHandler != nil {
		for _, e := range s.assetHandler.Store.ListEmployees() {
			if e.IsSigner && e.Status == "active" {
				out = append(out, coretypes.Signer{AID: e.PairwiseAID, Standing: "signer", Credential: e.VouchSig, Name: e.Name})
				seen[e.PairwiseAID] = true
			}
		}
	}
	if owner, ok := s.theOwner(); ok && !seen[owner] {
		out = append(out, coretypes.Signer{AID: owner, Standing: "owner", Name: "The owner"})
	}
	return out
}

// onlyActiveSigner is the organisation's signer when it has exactly one, and
// empty otherwise.
func (s *CoreServer) onlyActiveSigner() string {
	if signers := s.signers(); len(signers) == 1 {
		return signers[0].AID
	}
	return ""
}

// theOwner is the person this organisation answers to: the owner its own
// inception event names, or, with no such anchor, the one sealed when it was
// provisioned. Never the organisation itself, which is what ownerAuthority
// falls back to when nobody was named.
func (s *CoreServer) theOwner() (string, bool) {
	oa, err := s.ownerAuthority()
	if err != nil || oa == nil || oa.AID == "" {
		return "", false
	}
	if s.DataStore != nil {
		if id, _ := s.DataStore.GetIdentity(); id != nil && id.AID == oa.AID {
			return "", false
		}
	}
	return oa.AID, true
}

// selfOwnedHolder is the person who holds an Identity Agent that answers to
// no one else: its own identity is its owner authority (ownerAuthority's last
// resort), and no signer is on a roster. The holder is that identity, and the
// key that speaks for them is its current key. An organisation with a signer
// or a named owner is never this: nobody there is "the identity itself".
type selfOwnedHolder struct {
	aid, key string
}

// theHolderOfASelfOwnedAgent is the holder of this Identity Agent when it is
// self-owned, and whether it is. It is read from the same answer a signature as
// the owner is checked against, so the holder who can sign as the owner can
// close, and nobody else can.
func (s *CoreServer) theHolderOfASelfOwnedAgent() (*selfOwnedHolder, bool) {
	if s.DataStore == nil {
		return nil, false
	}
	id, _ := s.DataStore.GetIdentity()
	if id == nil || id.AID == "" || id.PublicKey == "" {
		return nil, false
	}
	oa, err := s.ownerAuthority()
	if err != nil || oa == nil || oa.AID != id.AID {
		return nil, false
	}
	if s.assetHandler != nil {
		for _, e := range s.assetHandler.Store.ListEmployees() {
			if e.IsSigner && e.Status == "active" {
				return nil, false
			}
		}
	}
	return &selfOwnedHolder{aid: id.AID, key: oa.PublicKey}, true
}

// KeySpeaksFor: only the identity's own current key speaks for the holder.
func (h *selfOwnedHolder) KeySpeaksFor(person, signer, verkey string) bool {
	if person != h.aid || verkey != h.key {
		return false
	}
	raw, err := iacrypto.KeyFromVerkeyQB64(verkey)
	if err != nil {
		return false
	}
	return signer == iacrypto.NonTransferableAIDQB64(raw)
}

// namedOwnerRoster admits, for a person's close or limit given only as the
// answer to Ask action 9 and never on a route, an owner the identity's key log
// names (or the owner sealed at provisioning where it names
// none), by the key this Identity Agent obeys for that owner's signatures and
// no other (ADR-077, amendment of 2026-12-13, decision 1). The key is read
// afresh for each check, so a rotation the owner's log shows is followed, as it
// is for a request signed as the owner.
type namedOwnerRoster struct{ s *CoreServer }

// KeySpeaksFor: the person is the named owner, the key is that owner's key in
// force, and the signer is that key's non-transferable identifier.
func (r namedOwnerRoster) KeySpeaksFor(person, signer, verkey string) bool {
	want, ok := r.s.namedOwnersKey(person)
	if !ok {
		return false
	}
	got, err := iacrypto.KeyFromVerkeyQB64(verkey)
	if err != nil || !bytes.Equal(want, got) {
		return false
	}
	return signer == iacrypto.NonTransferableAIDQB64(got)
}

// namedOwnersKey is the key of the owner this identity's key log names, from a
// verified key log of that owner's or the key sealed for them, or, where the
// log names nobody, of the owner sealed at provisioning. Never an unverified
// contact row, which the owner's request signatures fall back to, and never
// this Identity Agent itself (decision 1).
func (s *CoreServer) namedOwnersKey(owner string) ([]byte, bool) {
	if owner == "" || s.DataStore == nil {
		return nil, false
	}
	id, _ := s.DataStore.GetIdentity()
	if id == nil || id.AID == "" || id.AID == owner {
		return nil, false
	}
	sealed, serr := s.sealedOwnerAuthority()
	if theSealCannotBeRead(serr) {
		return nil, false
	}
	haveSealed := serr == nil && sealed != nil && sealed.AID == owner && sealed.PublicKey != ""
	var key string
	if owners, err := s.ownersOfOwnIdentity(id.AID); err == nil && len(owners) > 0 {
		named, nerr := namedOwner(owners, owner)
		if nerr != nil || named != owner {
			return nil, false
		}
		if k, ok := s.ownerKeyThatMovesForward(owner); ok {
			key = k
		} else if haveSealed {
			key = sealed.PublicKey
		}
	} else if haveSealed {
		key = sealed.PublicKey
	}
	if key == "" {
		return nil, false
	}
	raw, err := login.DecodeVerkey(key)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// errNoProvablePerson is a request that does not come from a person the
// organisation can prove.
var errNoProvablePerson = errors.New("a person speaks to an AI agent from an app paired to this " +
	"organisation, so the record can show which person asked")

// thePersonAsking is the person behind a request an app signed for a person who
// signed too (an_app_speaks_for_a_person_who_signed.go), or one a controller
// signed as the signer it belongs to, and the signature as proof of what they
// said.
func (s *CoreServer) thePersonAsking(r *http.Request) (coretypes.Signer, *coretypes.ControllerProof, error) {
	if app, ok := TheAppThatAsked(r); ok {
		return s.thePersonAnAppAsksFor(r, app)
	}
	// Only on the route a conversation is closed, reopened or limited on, so every
	// other request (a controller's, most of all) is read as it always was.
	if _, _, control := theControlAPersonSigns(r); control {
		if holder, ok := s.theHolderOfASelfOwnedAgent(); ok && s.theOwnerAsks(r) {
			return s.theHolderAsking(r, holder)
		}
	}
	grant, ok := TheControllerThatAsked(r)
	if !ok {
		return coretypes.Signer{}, nil, errNoProvablePerson
	}
	// Only an app speaks for a person with their own statement.
	if r.Header.Get(headerSpeakingFor) != "" || r.Header.Get(headerPersonStatement) != "" || r.Header.Get(headerPersonSalt) != "" {
		return coretypes.Signer{}, nil, errors.New("a controller speaks as the signer it belongs to, not for a person with their own statement")
	}
	// The person is read from the machine's record only where its grant still
	// stands, by the one check every request it signs is held to
	// (theStandingGrantOf): a grant withdrawn, expired or removed, a record
	// that cannot be read, or a signer or an expiry written into the file, is
	// refused, not attributed. Never the grant read when the request came in,
	// which may no longer be the machine's.
	current, err := s.theStandingGrantOf(grant.ControllerAID, time.Now().UTC())
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	grant = current
	person, err := s.signerOf(grant)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	// Settling the signer re-issues the machine's grant, so the grant named is
	// read again rather than taken from before.
	if g, ok, err := s.controllers().Get(grant.ControllerAID); err == nil && ok {
		grant.CredentialSAID = g.CredentialSAID
	}
	signed, sig, err := s.theRequestAsSigned(r, grant)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	body, err := readSignedBody(r)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	return person, &coretypes.ControllerProof{
		Controller: grant.ControllerAID, PublicKey: grant.PublicKey, SignedString: signed,
		Signature: sig, RequestBytes: body, ControllerGrant: grant.CredentialSAID,
	}, nil
}

// theHolderAsking is the holder of a self-owned Identity Agent saying a
// conversation is done, taken back or given more turns, on a request the gate
// admitted as the owner's. Their own statement is the proof kept, as for a
// person an app speaks for; the owner's request signature is not, because it
// covers a request that may carry their words.
func (s *CoreServer) theHolderAsking(r *http.Request, holder *selfOwnedHolder) (coretypes.Signer, *coretypes.ControllerProof, error) {
	body, err := readSignedBody(r)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	person, statement, salt, err := s.thePersonSpeaksFor(r, AppCaller{}, holder, body)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	return person, &coretypes.ControllerProof{
		Controller: holder.aid, PublicKey: holder.key, PersonStatement: statement, PersonSalt: salt,
	}, nil
}

// thePersonAnAppAsksFor is thePersonAsking for a request an app signed: the
// person is the one whose own statement the request carries. The app was held
// to its rate, and its signature over the request checked, when the gate
// admitted the request. The proof kept is the person's statement and its salt
// and the App Body credential that admitted the app's key: never the request,
// which carries the person's words, so nor the app's signature over it, which
// cannot be checked again without them. The statement is the record
// (ADR-067, ADR-068, amendment of 2026-11-10).
func (s *CoreServer) thePersonAnAppAsksFor(r *http.Request, app AppCaller) (coretypes.Signer, *coretypes.ControllerProof, error) {
	body, err := readSignedBody(r)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	person, statement, salt, err := s.thePersonAnAppSpeaksFor(r, app, body)
	if err != nil {
		return coretypes.Signer{}, nil, err
	}
	return person, &coretypes.ControllerProof{
		Controller: app.Host, PublicKey: app.Verkey, AppBody: app.Body,
		PersonStatement: statement, PersonSalt: salt,
	}, nil
}

// signerOf is the signer a controller belongs to: the one its grant names.
// A grant that names none is bound, the first time it is needed, to the
// organisation's only signer — so the machine keeps speaking as that person
// whoever joins later, rather than as whoever happens to be the only signer
// at the time of each message.
func (s *CoreServer) signerOf(g ControllerGrant) (coretypes.Signer, error) {
	signers := s.signers()
	if g.Signer != "" {
		for _, p := range signers {
			if p.AID == g.Signer {
				return p, nil
			}
		}
		return coretypes.Signer{}, fmt.Errorf("the signer this app belongs to is no longer an active signer of the organisation")
	}
	switch len(signers) {
	case 0:
		return coretypes.Signer{}, fmt.Errorf("this organisation has no signer on its roster and names no owner, " +
			"so nobody it can prove is asking. A signer joins by accepting the organisation's signer invitation from their own identity")
	case 1:
		if _, err := s.bindSigner(g.ControllerAID, signers[0].AID); err != nil {
			return coretypes.Signer{}, fmt.Errorf("which signer this app belongs to could not be recorded: %w", err)
		}
		return signers[0], nil
	}
	return coretypes.Signer{}, fmt.Errorf("this organisation has more than one signer, and this app has not " +
		"been tied to one of them, so the record could not say which person asked")
}

// personStillStands reports whether the person who opened a conversation is
// still someone the organisation can prove — checked on every ask made in
// their name, not only when they opened it.
func (s *CoreServer) personStillStands(p coretypes.Signer) bool {
	if p.AID == "" {
		return false
	}
	if p.Asset != "" {
		// A person an app spoke for stands where the asset says they do.
		return s.personStandsAtAsset(p.Asset, p.AID)
	}
	if p.Standing == "owner" {
		if owner, ok := s.theOwner(); ok && owner == p.AID {
			return true
		}
		// The holder of a self-owned Identity Agent stands for as long as it
		// is still self-owned (ADR-077 amendment).
		holder, ok := s.theHolderOfASelfOwnedAgent()
		return ok && holder.aid == p.AID
	}
	if s.assetHandler == nil {
		return false
	}
	for _, e := range s.assetHandler.Store.ListEmployees() {
		if e.PairwiseAID == p.AID && e.Status == "active" && (p.Standing != "signer" || e.IsSigner) {
			return true
		}
	}
	return false
}

// edgeSchema is the schema an edge to a Controller Grant states: the one the
// grant was issued under, or the current one where that is not known.
func edgeSchema(issuedUnder string) string {
	if issuedUnder != "" {
		return issuedUnder
	}
	return schemas.ControllerGrant.Schema.SAID
}
