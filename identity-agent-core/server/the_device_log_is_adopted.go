package server

// An Identity Agent where the identity's key is on another device takes up
// what that device signed.
//
// The device's key log is the identity's, since it holds the key. Whatever it
// has signed at the next place of the key log here is taken up here, whether
// the request for it is still waiting, was refused or expired here, or was
// withdrawn because its machine was removed: verified against the identity's
// current key and appended, so the two key logs never diverge. It is found in
// the device's reply, in what the device answers when asked to sign at a
// place it has already filled, or at the identity's witnesses; it is looked
// for before every grant is built here, and on every tick.
//
// A grant taken up that is no longer wanted here (its machine removed, its
// request withdrawn) is kept, so the registry's log is whole, is never in
// force, and is withdrawn at once by a revocation the device is asked to sign
// on the same queue, ahead of anything else.
//
// Signing is never split into a "prepare" and a "commit" on the device, which
// would reopen the window in which it signs two events at one place.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/go-chi/chi/v5"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/login"
	"identity-agent-core/schemas"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// adoptMu makes taking up what the device signed one pass at a time.
var adoptMu sync.Mutex

// adoptWhatTheDeviceSigned takes up, in order, every event the device that
// holds the key has signed beyond the key log here, offered first. It returns
// how many it took up.
func (s *CoreServer) adoptWhatTheDeviceSigned(offered *heldEvent) (int, error) {
	if s.DataStore == nil || !s.keyIsElsewhere() {
		return 0, nil
	}
	n, err := s.adoptInOrder(offered)
	if n > 0 {
		s.witnessOwnLog()
		s.buildNextBehind()
	}
	return n, err
}

func (s *CoreServer) adoptInOrder(offered *heldEvent) (int, error) {
	adoptMu.Lock()
	defer adoptMu.Unlock()
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return 0, fmt.Errorf("no identity")
	}
	if identity.HandedOver && identity.PublicKey == "" {
		// No one key signs for an identity handed over to several owners, so
		// no single device signs its events for this Identity Agent to take up.
		return 0, nil
	}
	pub, err := login.DecodeVerkey(identity.PublicKey)
	if err != nil {
		return 0, err
	}
	n := 0
	for n < 256 {
		tipSN, tipSAID, err := s.ownTip(identity.AID)
		if err != nil {
			return n, err
		}
		var candidates []heldEvent
		if offered != nil {
			candidates = append(candidates, *offered)
		}
		candidates = append(candidates, s.signedEventsAt(identity.AID, tipSN+1)...)
		raw, held := extensionOf(candidates, identity.AID, tipSN+1, tipSAID, pub)
		if raw == nil {
			break
		}
		if err := s.adoptOne(identity.AID, raw, held); err != nil && !errors.Is(err, errSignedNotWanted) {
			return n, fmt.Errorf("the event the device signed at place %d could not be taken up: %w", tipSN+1, err)
		}
		log.Printf("[grants] took up event %d of %s, signed on the device that holds the key", tipSN+1, identity.AID)
		n++
	}
	if n > 0 {
		s.settleAfterAdoption()
	}
	return n, nil
}

// ownTip is the place and identifier of the newest event of the key log here.
func (s *CoreServer) ownTip(aid string) (int, string, error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		return 0, "", fmt.Errorf("no key log for %s", aid)
	}
	last := events[len(events)-1]
	var body struct {
		D string `json:"d"`
	}
	_ = json.Unmarshal([]byte(last.EventJSON), &body)
	return last.SequenceNumber, body.D, nil
}

// signedEventsAt asks where the device's signed events can be found for the
// one at sn: the identity's witnesses.
func (s *CoreServer) signedEventsAt(aid string, sn int) []heldEvent {
	if s.fetchSignedEvent != nil {
		return s.fetchSignedEvent(aid, sn)
	}
	keeper, ok := s.KeriDriver.(drivers.KELKeeper)
	if !ok || s.WitnessService == nil {
		return nil
	}
	witnesses, _, err := keeper.WitnessConfig(aid)
	if err != nil || len(witnesses) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var out []heldEvent
	for _, ev := range s.WitnessService.EventsHeldAt(ctx, aid, sn, witnesses) {
		out = append(out, heldEvent{RawB64: ev.RawBytesB64, Signature: ev.CesrSignature})
	}
	return out
}

// extensionOf picks, among candidates, the interaction that extends the key
// log here at sn after prior, signed by the identity's current key.
func extensionOf(candidates []heldEvent, aid string, sn int, prior string, pub ed25519.PublicKey) ([]byte, heldEvent) {
	for _, c := range candidates {
		raw, err := base64.StdEncoding.DecodeString(c.RawB64)
		if err != nil || len(raw) == 0 || keri.ValidateEvent(raw) != nil {
			continue
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil || ev.Ilk != "ixn" || ev.Identifier != aid || int(ev.SN) != sn || ev.PriorSAID != prior {
			continue
		}
		if ok, err := login.VerifyString(string(raw), c.Signature, pub); err != nil || !ok {
			continue
		}
		return raw, c
	}
	return nil, heldEvent{}
}

// rowAsking finds what waits, or waited, here for the device to sign raw.
func (s *CoreServer) rowAsking(raw []byte) (waitingRow, bool) {
	for _, row := range s.waitingRows() {
		if ixn := row.Pending.interaction(); ixn != nil && bytes.Equal(ixn, raw) {
			return row, true
		}
	}
	return waitingRow{}, false
}

// stillAsked reports whether the request for a row is still open here.
func (s *CoreServer) stillAsked(row waitingRow) bool {
	if row.Pending.Closed != "" {
		return false
	}
	req, err := s.DataStore.GetSigningRequest(row.ID)
	if err != nil || req == nil || req.Status != SigningStatusPending {
		return false
	}
	if req.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, req.ExpiresAt); err == nil && exp.Before(time.Now()) {
			return false
		}
	}
	return true
}

// closeExpired marks a request still open in the store, and past its time,
// expired: what it asked for has been taken up without it.
func (s *CoreServer) closeExpired(id string) {
	if req, err := s.DataStore.GetSigningRequest(id); err == nil && req != nil && req.Status == SigningStatusPending {
		req.Status = SigningStatusExpired
		req.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
		_ = s.DataStore.SaveSigningRequest(*req)
	}
}

func (s *CoreServer) markSigned(id string) {
	if req, err := s.DataStore.GetSigningRequest(id); err == nil && req != nil {
		req.Status = SigningStatusSigned
		req.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
		_ = s.DataStore.SaveSigningRequest(*req)
	}
}

func (s *CoreServer) adoptOne(aid string, raw []byte, held heldEvent) error {
	var err error
	if row, ok := s.rowAsking(raw); ok {
		switch {
		case row.Pending.Prepared != nil:
			err = s.adoptGrant(row, held.Signature)
		case row.Pending.Registry != nil:
			err = s.adoptRegistry(row, held.Signature)
		case row.Pending.Delegation != nil:
			err = s.adoptDelegation(row, held.Signature)
		case row.Pending.Revocation != nil:
			err = s.adoptRevocation(row.ID, row.Pending.Revocation, held.Signature)
		}
		if row.Pending.interaction() != nil && !refusedForARecovery(err) {
			_ = s.DataStore.DeletePendingIssuance(row.ID)
		}
	} else {
		err = s.adoptFromParts(aid, raw, held)
	}
	if refusedForARecovery(err) {
		return err // it is taken up whole once the recovery has ended, with the row that asked for it
	}
	if err == nil || errors.Is(err, errSignedNotWanted) {
		return err
	}
	// What it anchors could not be kept here (a credential's log refused
	// it, say): the key-log event is taken up all the same, since the key
	// logs must never diverge, and what it anchors is reported.
	log.Printf("[grants] what event %s of %s anchors is not kept here: %v", saidOf(raw), aid, err)
	return s.adoptBare(aid, raw, held.Signature)
}

func saidOf(raw []byte) string {
	var b struct {
		D string `json:"d"`
	}
	_ = json.Unmarshal(raw, &b)
	return b.D
}

// withSignature runs append with the device's signature over raw to hand.
func (s *CoreServer) withSignature(raw []byte, signature string, appendIt func() error) error {
	s.engineKeepsCredentialLogs()
	key := base64.StdEncoding.EncodeToString(raw)
	s.signedElsewhere.Store(key, signature)
	defer s.signedElsewhere.Delete(key)
	return appendIt()
}

// adoptGrant takes up a grant the device signed. Where it is still asked for
// here and still what it grants, it is in force as if the reply had come;
// otherwise it is kept, never in force, and withdrawn.
func (s *CoreServer) adoptGrant(row waitingRow, signature string) error {
	p := row.Pending
	preparer, ok := s.KeriDriver.(drivers.PreparedIssuer)
	if !ok {
		return fmt.Errorf("this engine cannot append a prepared grant")
	}
	var result *drivers.DriverIssueCredentialResponse
	if err := s.withSignature(p.Prepared.IxnRaw, signature, func() (err error) {
		result, err = preparer.AppendPreparedIssuance(p.Spec.Issuer, p.Prepared)
		return err
	}); err != nil {
		return err
	}
	asked := s.stillAsked(row)
	// What waited, and the request it answers, are closed only once what the
	// signature does here is recorded for the holder. Until then a machine
	// whose grant this is reads as waiting, which is what it is; closed first,
	// a machine granted before would read for a moment as one whose record
	// lost its grant, and be refused for that (theGrantDoesNotStand).
	settled := false
	settle := func() {
		if settled {
			return
		}
		settled = true
		_ = s.DataStore.DeletePendingIssuance(row.ID)
		if asked {
			// Answered: signed, whether or not it is in force here.
			s.markSigned(row.ID)
		} else {
			s.closeExpired(row.ID)
		}
	}
	kind := grantKindNamed(p.Spec.Schema)
	why := fmt.Errorf("it was no longer asked for here")
	if asked && kind != nil {
		shown, err := sameAsBuilt(p)
		if err == nil {
			err = s.stillWhatItGrants(kind, shown)
		}
		if err == nil {
			err = s.checkAuthorisationOf(p.Prepared.AcdcRaw, p.Spec.Issuer, "", "", p.Spec.by())
		}
		if err == nil {
			// A capability grant the owner changed replaces the one standing,
			// read before the new one is recorded so it is not among them.
			superseded := s.capabilityGrantsStanding(kind, p.Spec.Holder)
			said, ferr := s.finishIssuance(kind, result, p.Spec.Holder, p.Spec.Issuer, p.Spec.Expiry,
				p.Prepared.Registry, p.Spec.RequestDigest, p.Spec.by())
			if ferr == nil {
				s.grantArrived(kind, p.Spec, said)
				settle()
				// Withdrawn only now that the new one stands, never before.
				s.withdrawSuperseded(superseded, said)
				return nil
			}
			err = ferr
		}
		why = err
		log.Printf("[grants] the grant the device signed for %s is not in force here, and is withdrawn: %v", p.Spec.Holder, err)
	}
	// Closed once the grant is kept not in force, and before its withdrawal is
	// asked for, which would otherwise wait behind what is being closed.
	err := s.keepAndWithdraw(p.Spec.Schema, p.Spec.Holder, p.Spec.Issuer, p.Prepared.Registry, result, settle)
	settle()
	// What was kept behind it meanwhile (a withdrawal asked for while it was
	// still open, say) is built by the caller, once it holds no lock that
	// building can need: adoptWhatTheDeviceSigned after its pass, and
	// completeGrant on its way out.
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: %v", errSignedNotWanted, why)
}

// errSignedNotWanted is a grant the device signed that is taken up here, never
// in force, and withdrawn.
var errSignedNotWanted = errors.New("the grant was signed, is not in force here, and its withdrawal has been asked for")

// keepAndWithdraw keeps a grant the device signed that is not wanted here,
// marked so it is never in force, and asks the device to withdraw it. kept,
// if given, runs once the grant is kept and before its withdrawal is asked.
func (s *CoreServer) keepAndWithdraw(schema, holder, issuer, registry string, result *drivers.DriverIssueCredentialResponse, kept func()) error {
	name := schema
	if kind := grantKindNamed(schema); kind != nil {
		name = kind.Schema.Name
	}
	if err := s.DataStore.SaveCredential(store.CredentialRecord{
		SAID:           result.AcdcSaid,
		IssuerAID:      issuer,
		HolderAID:      holder,
		SchemaSAID:     schema,
		AcdcJson:       result.AcdcJsonB64,
		IxnSAID:        result.IxnSaid,
		IssuedAt:       time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z07:00"),
		Status:         credentialStatusWithdrawing,
		Format:         "acdc",
		CredentialType: name,
		RegistrySAID:   registry,
		IssSAID:        result.IssSaid,
	}); err != nil {
		return err
	}
	if kept != nil {
		kept()
	}
	return s.queueRevocation(result.AcdcSaid)
}

// credentialStatusWithdrawing is a grant in the key log that is not wanted
// here and waits for the device to sign its revocation: never in force.
const credentialStatusWithdrawing = "withdrawing"

// adoptRegistry takes up a registry inception the device signed, and builds
// the grant that waited behind it if that is still asked for.
func (s *CoreServer) adoptRegistry(row waitingRow, signature string) error {
	p := row.Pending
	preparer, ok := s.KeriDriver.(drivers.PreparedIssuer)
	if !ok {
		return fmt.Errorf("this engine cannot append a prepared registry")
	}
	if err := s.withSignature(p.Registry.IxnRaw, signature, func() error {
		_, err := preparer.AppendPreparedRegistry(p.Spec.Issuer, p.Registry)
		return err
	}); err != nil {
		return err
	}
	asked := s.stillAsked(row)
	_ = s.DataStore.DeletePendingIssuance(row.ID)
	if !asked {
		s.closeExpired(row.ID)
	}
	if asked {
		s.markSigned(row.ID)
		if grantKindNamed(p.Spec.Schema) != nil {
			return s.keepBehind(pendingIssuance{Kind: waitingBehind, Spec: p.Spec})
		}
	}
	return nil
}

// adoptRevocation takes up a revocation the device signed.
func (s *CoreServer) adoptRevocation(id string, p *drivers.PreparedRevocation, signature string) error {
	revoker, ok := s.KeriDriver.(drivers.PreparedRevoker)
	if !ok {
		return fmt.Errorf("this engine cannot append a prepared revocation")
	}
	if err := s.withSignature(p.IxnRaw, signature, func() error {
		_, err := revoker.AppendPreparedRevocation(p.Issuer, p)
		return err
	}); err != nil {
		return err
	}
	_ = s.recordWithdrawn(p.AcdcSAID, "revoked")
	if id != "" {
		_ = s.DataStore.DeletePendingIssuance(id)
		s.markSigned(id)
	}
	return nil
}

// adoptFromParts takes up an event this Identity Agent no longer holds the
// parts of, from the parts the device kept with it; failing those, the
// interaction alone, reported as anchoring what is not held here.
func (s *CoreServer) adoptFromParts(aid string, raw []byte, held heldEvent) error {
	dec := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(held.Parts[k]); return b }
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return err
	}
	switch {
	case held.Parts["revocation_b64"] != "":
		shown, err := authorisation.WhatSigningRevokes(raw, dec("revocation_b64"), dec("credential_b64"))
		if err != nil {
			return err
		}
		rev, err := keri.VerifyTELEvent(dec("revocation_b64"))
		if err != nil {
			return err
		}
		return s.adoptRevocation("", &drivers.PreparedRevocation{Issuer: aid, Registry: shown.Registry, AcdcSAID: shown.Credential,
			IssSAID: rev.Prior, RevRaw: dec("revocation_b64"), RevSAID: rev.SAID, IxnRaw: raw, IxnSAID: ev.SAID, SN: int(ev.SN), Prior: ev.PriorSAID}, held.Signature)
	case held.Parts["delegated_inception_b64"] != "":
		// An approval the device signed for an asset no longer asked for here:
		// its key log has it, so this one takes it up as it is.
		if _, err := authorisation.WhatSigningApproves(raw, dec("delegated_inception_b64")); err != nil {
			return err
		}
		return s.adoptBare(aid, raw, held.Signature)
	case held.Parts["registry_b64"] != "":
		shown, err := authorisation.WhatSigningRegisters(raw, dec("registry_b64"))
		if err != nil {
			return err
		}
		vcp, err := keri.VerifyTELEvent(dec("registry_b64"))
		if err != nil {
			return err
		}
		preparer, ok := s.KeriDriver.(drivers.PreparedIssuer)
		if !ok {
			return fmt.Errorf("this engine cannot append a prepared registry")
		}
		p := &drivers.PreparedRegistry{Issuer: aid, Registry: shown.Registry, VcpRaw: dec("registry_b64"), VcpSAID: vcp.SAID,
			IxnRaw: raw, IxnSAID: ev.SAID, SN: int(ev.SN), Prior: ev.PriorSAID}
		return s.withSignature(raw, held.Signature, func() error {
			_, err := preparer.AppendPreparedRegistry(aid, p)
			return err
		})
	case held.Parts["credential_b64"] != "" && held.Parts["issuance_b64"] != "":
		shown, err := authorisation.WhatSigningGrants(raw, dec("issuance_b64"), dec("credential_b64"))
		if err != nil {
			return err
		}
		iss, err := keri.VerifyTELEvent(dec("issuance_b64"))
		if err != nil {
			return err
		}
		preparer, ok := s.KeriDriver.(drivers.PreparedIssuer)
		if !ok {
			return fmt.Errorf("this engine cannot append a prepared grant")
		}
		p := &drivers.PreparedIssuance{Issuer: aid, Registry: shown.Registry, AcdcRaw: dec("credential_b64"), AcdcSAID: shown.Credential,
			IssRaw: dec("issuance_b64"), IssSAID: iss.SAID, IxnRaw: raw, IxnSAID: ev.SAID, SN: int(ev.SN), Prior: ev.PriorSAID}
		var result *drivers.DriverIssueCredentialResponse
		if err := s.withSignature(raw, held.Signature, func() (err error) {
			result, err = preparer.AppendPreparedIssuance(aid, p)
			return err
		}); err != nil {
			return err
		}
		return s.keepAndWithdraw(schemaSigned(shown), shown.Holder, aid, shown.Registry, result, nil)
	}
	return s.adoptBare(aid, raw, held.Signature)
}

// schemaSigned is the schema a grant the device signed was issued under: an AI
// agent's is kept in the version it was issued in, never in the newest.
func schemaSigned(shown *authorisation.ToSign) string {
	switch shown.Kind {
	case "ai_agent":
		return shown.Schema
	case "app":
		return schemas.AppGrant.Schema.SAID
	}
	if schemas.IsControllerGrantSchema(shown.Schema) {
		return shown.Schema // a machine's, in the version it was issued in
	}
	return schemas.ControllerGrant.Schema.SAID
}

// adoptBare takes up an interaction alone, when what it anchors is not to be
// had: the key log stays the device's, and what it anchors is reported.
func (s *CoreServer) adoptBare(aid string, raw []byte, signature string) error {
	keeper, ok := s.KeriDriver.(drivers.KELKeeper)
	if !ok {
		return fmt.Errorf("this engine cannot keep its key log")
	}
	var body struct {
		D string            `json:"d"`
		A []json.RawMessage `json:"a"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	data := make([]interface{}, 0, len(body.A))
	for _, a := range body.A {
		data = append(data, a)
	}
	keep := func(k drivers.KELKeep) error {
		if !bytes.Equal(k.Raw, raw) {
			return fmt.Errorf("the interaction built here is not the one the device signed")
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal(k.Raw, &parsed); err != nil {
			return err
		}
		rec, err := s.ownInteractionRecord(aid, parsed, base64.StdEncoding.EncodeToString(k.Raw), k.SN, k.Signature)
		if err != nil {
			return err
		}
		return s.keepAnEntryOf(aid, func() error {
			// What it anchors is not held, but a revocation it anchors of a
			// credential on record is known from the seal alone. Recorded here,
			// once the engine has verified the signature, and before the event is
			// kept: stopped between the two, the event is still to take up and
			// this is done again.
			if err := s.recordWhatTheSealsRevoke(aid, body.A); err != nil {
				return err
			}
			return s.DataStore.SaveEvent(rec)
		})
	}
	if err := s.withSignature(raw, signature, func() error {
		_, err := keeper.InteractKept(aid, data, keep)
		return err
	}); err != nil {
		return err
	}
	s.noteAnchoredNotHeld(body.D, body.A)
	return nil
}

const anchoredNotHeldFile = "anchored_not_held.json"

// notHeldAnchor is an interaction taken up whose anchored events this
// Identity Agent could not obtain, and what it anchors: for each, the
// credential (or registry) and the event of its log, by place and digest.
type notHeldAnchor struct {
	Interaction string            `json:"interaction"`
	Anchors     []json.RawMessage `json:"anchors"`
}

// noteAnchoredNotHeld records an interaction taken up whose anchored events
// this Identity Agent could not obtain.
func (s *CoreServer) noteAnchoredNotHeld(said string, anchors []json.RawMessage) {
	list, err := s.anchoredNotHeld()
	if err == nil {
		// Not over a list that cannot be read, which would lose every
		// interaction it holds (readKeptRecord).
		list = append(list, notHeldAnchor{Interaction: said, Anchors: anchors})
		if b, merr := json.Marshal(list); merr == nil {
			if werr := atomicfile.Write(filepath.Join(s.DataDir, anchoredNotHeldFile), b, 0o600); werr != nil {
				log.Printf("[grants] %s could not be added to the interactions whose anchors are not held: %v", said, werr)
			}
		}
	}
	log.Printf("[grants] took up %s, signed on the device that holds the key; what it anchors (%s) is not held here", said, anchors)
}

// anchoredNotHeld is every interaction noted by noteAnchoredNotHeld. A list
// that is there and cannot be read is an error, and nothing may be saved over
// it.
func (s *CoreServer) anchoredNotHeld() ([]notHeldAnchor, error) {
	var list []notHeldAnchor
	if _, err := readKeptRecord(filepath.Join(s.DataDir, anchoredNotHeldFile),
		"the list of interactions whose anchored events are not held here",
		"this Identity Agent cannot say which of them are missing", errRecordUnreadable, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// settleAfterAdoption deals with every interaction that waited at a place the
// key log has now moved past: one still asked for is built again behind what
// waits; one no longer asked for is dropped.
func (s *CoreServer) settleAfterAdoption() {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return
	}
	tip, _, err := s.ownTip(identity.AID)
	if err != nil {
		return
	}
	for _, row := range s.waitingRows() {
		place := placeOf(row.Pending)
		if place < 0 || place > tip {
			continue
		}
		asked := s.stillAsked(row)
		_ = s.DataStore.DeletePendingIssuance(row.ID)
		if !asked && row.Pending.Revocation == nil {
			s.closeExpired(row.ID)
			continue
		}
		// A withdrawal that expired is asked for again; one refused was
		// recorded so when it was refused, and is not here.
		if req, err := s.DataStore.GetSigningRequest(row.ID); err == nil && req != nil {
			req.Status = SigningStatusRefused
			req.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
			_ = s.DataStore.SaveSigningRequest(*req)
		}
		behind := pendingIssuance{Kind: waitingBehind, Spec: row.Pending.Spec, Revokes: row.Pending.Revokes}
		if err := s.keepBehind(behind); err != nil {
			log.Printf("[grants] %s could not be kept to build again: %v", row.ID, err)
		}
	}
}

func placeOf(p pendingIssuance) int {
	switch {
	case p.Prepared != nil:
		return p.Prepared.SN
	case p.Registry != nil:
		return p.Registry.SN
	case p.Revocation != nil:
		return p.Revocation.SN
	}
	return -1
}

// keepBehind keeps something to build once nothing waits for the device.
func (s *CoreServer) keepBehind(p pendingIssuance) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.DataStore.SavePendingIssuance(fmt.Sprintf("%s-%020d", waitingBehind, time.Now().UnixNano()), string(body))
}

// queueRevocation asks the device that holds the key to withdraw a grant, or
// keeps it to ask once nothing else waits.
func (s *CoreServer) queueRevocation(said string) error {
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil {
		return fmt.Errorf("no credential %s to withdraw", said)
	}
	says := s.whatTheLogSaysOf(*rec)[said]
	// Already withdrawn in the key log, as the device signed it, though its
	// revocation event may not have reached here: revoked, and not asked again.
	if says.revoked && (rec.Status == credentialStatusWithdrawing || rec.Status == "revoked") {
		s.withdrawnInTheKeyLog(said)
		return fmt.Errorf("%w: the key log already withdraws it, so it is not waiting to be withdrawn", errAlreadyAsked)
	}
	// One recorded as revoked, whose revocation the key log does not hold,
	// stays recorded so and is asked for like any other.
	if !s.stillToWithdraw(rec, says) {
		return fmt.Errorf("%w: the grant is %q, not waiting to be withdrawn", errAlreadyAsked, rec.Status)
	}
	if s.alreadyRevoked(rec.RegistrySAID, said) {
		return fmt.Errorf("the revocation of %s is made and kept here, and is not anchored in the key log; the device cannot be asked to make it again", said)
	}
	if state := s.withdrawalState(said); state == "waiting" || state == "queued" {
		return fmt.Errorf("%w: its withdrawal is already %s", errAlreadyAsked, state)
	}
	// Asked for afresh: whatever was asked before, refused or expired, is
	// done with.
	for _, row := range s.waitingRows() {
		if row.Pending.Revokes == said && (row.Pending.Kind == withdrawalRefusedKind || !s.stillAsked(row)) {
			_ = s.DataStore.DeletePendingIssuance(row.ID)
			s.closeExpired(row.ID)
		}
	}
	if s.anInteractionWaits() {
		return s.keepBehind(pendingIssuance{Kind: waitingBehind, Spec: grantSpec{Issuer: rec.IssuerAID}, Revokes: said})
	}
	revoker, ok := s.KeriDriver.(drivers.PreparedRevoker)
	if !ok {
		return fmt.Errorf("this engine cannot prepare a revocation")
	}
	p, err := revoker.PrepareRevocation(rec.IssuerAID, said, rec.RegistrySAID)
	if err != nil {
		return err
	}
	acdc, err := base64.StdEncoding.DecodeString(rec.AcdcJson)
	if err != nil {
		return err
	}
	shown, err := authorisation.WhatSigningRevokes(p.IxnRaw, p.RevRaw, acdc)
	if err != nil {
		return err
	}
	_, err = s.queueForTheKey(signingKindRevocation, pendingIssuance{Kind: signingKindRevocation, Spec: grantSpec{Issuer: rec.IssuerAID},
		Revocation: p, Revokes: said, RevokedAcdc: acdc}, p.IxnRaw, summaryOf(shown))
	return err
}

// completeRevocation acts on the signature the device made over a grant's
// revocation.
func (s *CoreServer) completeRevocation(requestID string, pending pendingIssuance, signature string) error {
	err := s.adoptRevocation(requestID, pending.Revocation, signature)
	if errors.Is(err, drivers.ErrStalePreparation) {
		_ = s.DataStore.DeletePendingIssuance(requestID)
		if qerr := s.queueRevocation(pending.Revokes); qerr != nil {
			return fmt.Errorf("%w, and it could not be built again: %v", err, qerr)
		}
		return fmt.Errorf("%w; it has been built again and asked for afresh", err)
	}
	if err != nil {
		return err
	}
	s.witnessOwnLog()
	s.buildNextBehind()
	return nil
}

// unsignedOwnEvents are the places of events in the key log here that carry
// no signature: written by an earlier version where the key is now on
// another device, which never held them, so it cannot extend this key log.
func (s *CoreServer) unsignedOwnEvents() []int {
	if s.DataStore == nil {
		return nil
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return nil
	}
	events, err := s.DataStore.GetEvents(identity.AID)
	if err != nil {
		return nil
	}
	return unsignedAmong(events)
}

func unsignedAmong(events []store.EventRecord) []int {
	var out []int
	for _, ev := range events {
		if ev.CesrSignature == "" && ev.SequenceNumber > 0 {
			out = append(out, ev.SequenceNumber)
		}
	}
	return out
}

// errUnsignedKeyLog is a key log here holding events the device that holds
// the key never signed: nothing can be asked of that device until they are
// discarded or signed.
var errUnsignedKeyLog = errors.New("this Identity Agent's key log holds events written by an earlier version without the identity's key, which the device that holds the key never had; nothing can be signed there until they are discarded (POST /api/key-log/unsigned-events/discard)")

// handleAdoptSigned takes up an event the device that holds the key signed,
// as it answered when asked to sign at a place it had already filled.
func (s *CoreServer) handleAdoptSigned(w http.ResponseWriter, r *http.Request) {
	if !s.isOwner(r) {
		writeError(w, http.StatusForbidden, "owner only", "only this agent's owner hands it what its key signed")
		return
	}
	var held heldEvent
	if err := json.NewDecoder(r.Body).Decode(&held); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body", err.Error())
		return
	}
	// An event already here whose revocation did not come with it.
	if kept, err := s.takeUpWhatIsAnchored(held); err != nil || kept {
		if err != nil {
			writeError(w, http.StatusConflict, "not taken up", err.Error())
			return
		}
		writeJSON(w, map[string]int{"adopted": 0, "anchored_taken_up": 1})
		return
	}
	n, err := s.adoptWhatTheDeviceSigned(&held)
	if err != nil {
		writeError(w, http.StatusConflict, "not taken up", err.Error())
		return
	}
	if n == 0 {
		writeError(w, http.StatusUnprocessableEntity, "not taken up",
			"it does not extend this key log, or is not signed by the identity's current key")
		return
	}
	writeJSON(w, map[string]int{"adopted": n})
}

// keyLogReport says, where the key is on another device, what stands in the
// way of that device extending the key log here, or what the key log here
// anchors that is not held here.
func (s *CoreServer) keyLogReport() map[string]any {
	out := map[string]any{}
	if pending := s.withdrawingGrants(); len(pending) > 0 {
		var list []map[string]string
		for _, c := range pending {
			state := s.withdrawalState(c.SAID)
			entry := map[string]string{"credential": c.SAID, "holder": c.HolderAID, "kind": c.CredentialType, "withdrawal": state,
				"detail": "Removed here, but still authorised in the published record until the device signs its withdrawal."}
			if state == "refused" {
				entry["detail"] = "Removed here, but still authorised in the published record: the device refused its withdrawal. " +
					"Ask again with POST /api/grants/withdrawing/" + c.SAID + "/ask."
			}
			list = append(list, entry)
		}
		out["grants_withdrawing"] = list
	}
	if !s.keyIsElsewhere() {
		return out
	}
	if unsigned := s.unsignedOwnEvents(); len(unsigned) > 0 {
		out["key_log_unsigned_events"] = unsigned
		out["key_log_detail"] = fmt.Sprintf("%d event(s) of this identity's key log here (places %v) were written by an earlier "+
			"version without the identity's key, and the device that holds the key never had them. Nothing can be signed "+
			"there until they are discarded or signed.", len(unsigned), unsigned)
	}
	if notHeld, err := s.anchoredNotHeld(); err != nil {
		out["key_log_anchors_not_held_unreadable"] = err.Error()
	} else if len(notHeld) > 0 {
		out["key_log_anchors_not_held"] = notHeld
	}
	return out
}

// withdrawnInTheKeyLog records a grant the key log here already withdraws as
// revoked, and drops whatever was kept to ask for its withdrawal.
func (s *CoreServer) withdrawnInTheKeyLog(said string) {
	_ = s.recordWithdrawn(said, "revoked")
	for _, row := range s.waitingRows() {
		if row.Pending.Revokes == said {
			_ = s.DataStore.DeletePendingIssuance(row.ID)
			s.closeExpired(row.ID)
		}
	}
	log.Printf("[grants] %s is withdrawn in the key log, as signed on the device that holds the key", said)
}

// takeUpWhatIsAnchored keeps what an event already in the key log here
// anchors, from the parts the device kept with it: a revocation that did not
// reach here with the event.
func (s *CoreServer) takeUpWhatIsAnchored(held heldEvent) (bool, error) {
	raw, err := base64.StdEncoding.DecodeString(held.RawB64)
	if err != nil {
		return false, nil
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return false, nil
	}
	events, err := s.DataStore.GetEvents(ev.Identifier)
	if err != nil {
		return false, nil
	}
	here := false
	for _, e := range events {
		if e.SequenceNumber == int(ev.SN) && e.RawBytesB64 == held.RawB64 {
			here = true
		}
	}
	if !here || held.Parts["revocation_b64"] == "" {
		return false, nil
	}
	dec := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(held.Parts[k]); return b }
	shown, err := authorisation.WhatSigningRevokes(raw, dec("revocation_b64"), dec("credential_b64"))
	if err != nil {
		return false, err
	}
	if err := s.keepCredentialEvent(shown.Registry, shown.Credential, held.Parts["revocation_b64"]); err != nil {
		return false, err
	}
	s.withdrawnInTheKeyLog(shown.Credential)
	return true, nil
}

// withdrawalRefusedKind marks a withdrawal the device refused: the grant stays
// in force in the published record until it is asked for again. Not asked
// for again on its own, since refusing may be the owner's choice.
const withdrawalRefusedKind = "withdrawal-refused"

// withdrawalRefused records that the device refused the withdrawal asked for
// by request id.
func (s *CoreServer) withdrawalRefused(id string) {
	body, ok, err := s.DataStore.GetPendingIssuance(id)
	if err != nil || !ok {
		return
	}
	var p pendingIssuance
	if json.Unmarshal([]byte(body), &p) != nil || p.Revokes == "" {
		return
	}
	_ = s.DataStore.DeletePendingIssuance(id)
	_ = s.keepRow(withdrawalRefusedKind+"-"+p.Revokes, pendingIssuance{Kind: withdrawalRefusedKind, Spec: grantSpec{Issuer: p.Spec.Issuer}, Revokes: p.Revokes})
}

func (s *CoreServer) keepRow(id string, p pendingIssuance) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.DataStore.SavePendingIssuance(id, string(body))
}

// withdrawalState says where the withdrawal of a grant that is not wanted
// stands: waiting for the device, queued behind what waits, refused by it,
// or expired (or never asked), which is asked for again.
func (s *CoreServer) withdrawalState(said string) string {
	state := "expired"
	for _, row := range s.waitingRows() {
		if row.Pending.Revokes != said {
			continue
		}
		switch {
		case row.Pending.Kind == withdrawalRefusedKind:
			return "refused"
		case row.Pending.Kind == waitingBehind:
			state = "queued"
		case s.stillAsked(row):
			return "waiting"
		}
	}
	return state
}

// inTheKeyLog is what an issuer's key log anchors of a credential, and whether
// that log could not be read.
type inTheKeyLog struct{ issued, revoked, unread bool }

// whatTheLogSaysOf reads, for each credential, what its issuer's key log kept
// here anchors of it. Whether a withdrawal is done is decided on this and on
// nothing else: not on the credential's record, and not on how a request to
// the device stands. A log that cannot be read shows no withdrawal as done, and
// the credential as issued.
func (s *CoreServer) whatTheLogSaysOf(creds ...store.CredentialRecord) map[string]inTheKeyLog {
	out := map[string]inTheKeyLog{}
	logs := map[string]whatTheLogSaysOfCredentials{}
	unread := map[string]bool{}
	for _, c := range creds {
		held, read := logs[c.IssuerAID]
		if !read && !unread[c.IssuerAID] {
			var err error
			if held, err = s.whatTheLogSaysOfCredentials(c.IssuerAID); err != nil {
				log.Printf("[credential] whether a withdrawal is done cannot be read: %v", err)
				unread[c.IssuerAID] = true
			}
			logs[c.IssuerAID] = held
		}
		if unread[c.IssuerAID] {
			out[c.SAID] = inTheKeyLog{issued: true, unread: true}
			continue
		}
		_, revoked := held.revokedAt[c.SAID]
		out[c.SAID] = inTheKeyLog{issued: held.issued[c.SAID], revoked: revoked}
	}
	return out
}

// stillToWithdraw is whether a grant not wanted here is still authorized in the
// key log, which says what is given, and the device is the one to withdraw it.
func (s *CoreServer) stillToWithdraw(c *store.CredentialRecord, says inTheKeyLog) bool {
	return !says.revoked && (c.Status == credentialStatusWithdrawing ||
		c.Status == "revoked" && says.issued && s.withdrawnByTheDevice(c))
}

// withdrawingGrants are the grants that are not wanted here and that the
// device that holds the key is still to withdraw.
func (s *CoreServer) withdrawingGrants() []store.CredentialRecord {
	left, _ := s.withdrawals()
	return left
}

// withdrawals are the grants not wanted here that the device is still to
// withdraw, and those the key log withdraws whose records do not say so yet.
func (s *CoreServer) withdrawals() (left, unrecorded []store.CredentialRecord) {
	all, err := s.DataStore.GetCredentials()
	if err != nil {
		return nil, nil
	}
	notWanted := slices.DeleteFunc(all, func(c store.CredentialRecord) bool {
		return c.Status != credentialStatusWithdrawing && !(c.Status == "revoked" && s.withdrawnByTheDevice(&c))
	})
	says := s.whatTheLogSaysOf(notWanted...)
	for _, c := range notWanted {
		switch {
		case s.stillToWithdraw(&c, says[c.SAID]):
			left = append(left, c)
		case c.Status == credentialStatusWithdrawing:
			unrecorded = append(unrecorded, c)
		}
	}
	return left, unrecorded
}

// askAgainForWithdrawals asks the device again for every withdrawal that
// expired, or was never asked for; a refused one is left to the owner.
func (s *CoreServer) askAgainForWithdrawals() {
	left, unrecorded := s.withdrawals()
	for _, c := range unrecorded {
		s.withdrawnInTheKeyLog(c.SAID)
	}
	for _, c := range left {
		if s.withdrawalState(c.SAID) != "expired" || s.alreadyRevoked(c.RegistrySAID, c.SAID) {
			continue
		}
		if err := s.queueRevocation(c.SAID); err != nil {
			log.Printf("[grants] the withdrawal of %s could not be asked for again: %v", c.SAID, err)
		}
	}
}

// handleAskAgainToWithdraw asks the device again to withdraw a grant that is
// not wanted here, after it refused.
func (s *CoreServer) handleAskAgainToWithdraw(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		writeError(w, http.StatusForbidden, "owner only", "only this agent's owner asks for a withdrawal")
		return
	}
	said := chi.URLParam(r, "said")
	c, err := s.DataStore.GetCredential(said)
	if err != nil || c == nil {
		writeError(w, http.StatusNotFound, "nothing to withdraw", "no grant here has that identifier")
		return
	}
	if err := s.queueRevocation(said); err != nil {
		writeError(w, http.StatusConflict, "not asked again", err.Error())
		return
	}
	writeJSON(w, map[string]string{"withdrawal": s.withdrawalState(said)})
}

// errAlreadyAsked is something asked of the device that holds the key that is
// already asked for, or already done: asked twice, the device would sign it
// twice, and the second could not be kept.
var errAlreadyAsked = errors.New("this is already asked of the device that holds the key, or done")
