package server

// What the device that holds the identity's key is asked next.
//
// That device is asked for one thing at a time, since each extends the key log
// at its tip. Whatever is to be asked is first kept as a row (keepToAsk), and
// askNext alone chooses among the rows and asks: first the grants of machines that
// are gone, removed by the owner or given back by the machine itself; then new
// machines, which only the owner asks for; after that everything a machine in force
// can ask for too; and within each of these, first come, first served. What is
// before the device stays there until it is answered or its time is over.
//
// A row goes only once its request is kept, so a stop at any point loses
// nothing.

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"identity-agent-core/authorisation"
	"identity-agent-core/drivers"
	"identity-agent-core/schemas"
)

// groupOf is where what is kept comes in the order: 0, a removal by the
// owner, or a borrowed machine's end of its own grant; 1, a new machine; 2, anything
// else.
func (s *CoreServer) groupOf(p pendingIssuance) int {
	switch {
	case p.Revokes != "" && (p.Now || s.theOwnerRemoved(p.Revokes)):
		return 0
	case schemas.IsControllerGrantSchema(p.Spec.Schema):
		return 1
	}
	return 2
}

// theOwnerRemoved reports whether a grant to withdraw, on a row without the mark, is
// that of a machine the owner removed or authorised anew, or of a borrowed one that
// ended its own (gaveBack): it is no longer here under that grant. While the list of
// machines is kept, nobody else can bring that about: a machine in force can end
// another's grant, and leaves it here. Where the list was
// lost, as after a restore, every earlier machine's grant reads as removed. After a no
// it is the owner's again once they ask again.
func (s *CoreServer) theOwnerRemoved(said string) bool {
	_, refused, _ := s.DataStore.GetPendingIssuance(withdrawalRefusedKind + "-" + said)
	return !refused && s.noLongerHereUnder(said)
}

// noLongerHereUnder reports whether the machine granted said is not on the list
// under that grant.
func (s *CoreServer) noLongerHereUnder(said string) bool {
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil || !schemas.IsControllerGrantSchema(rec.SchemaSAID) {
		return false
	}
	g, _, err := s.controllers().Get(rec.HolderAID)
	return err == nil && g.CredentialSAID != said
}

// keepToAsk keeps what p asks for until it is its turn. instead, if given, is
// the row it is kept in place of, dropped once it is. What is kept or asked for
// already is not kept twice; the owner asking for it too makes it theirs, and what
// was theirs when its time ran out still is. A grant asked for anew takes the place
// of what waits for the same holder.
func (s *CoreServer) keepToAsk(p pendingIssuance, instead string) error {
	p = pendingIssuance{Kind: waitingBehind, Spec: p.Spec, AssetID: p.AssetID, Revokes: p.Revokes, Now: p.Now, Place: p.Place}
	if instead == "" && len(s.unsignedOwnEvents()) > 0 {
		return errUnsignedKeyLog
	}
	anew := instead == "" && p.Spec.Holder != ""
	for _, row := range s.waitingRows() {
		if anew || row.ID == instead || !sameSubject(row.Pending, p) {
			continue
		}
		if row.Pending.Kind != waitingBehind && !s.stillAsked(row) {
			p.Now = p.Now || row.Pending.Now
			continue
		}
		if p.Now {
			row.Pending.Now = true
			if err := s.keepRow(row.ID, row.Pending); err != nil {
				return err
			}
		}
		if instead != "" {
			_ = s.DataStore.DeletePendingIssuance(instead)
		}
		return fmt.Errorf("%w: it is already waiting (%s)", errAlreadyAsked, row.ID)
	}
	id := cmp.Or(p.Place, fmt.Sprintf("%s-%020d", waitingBehind, time.Now().UnixNano()))
	if err := s.keepRow(id, p); err != nil {
		return err
	}
	if instead != "" {
		_ = s.DataStore.DeletePendingIssuance(instead)
	}
	if anew {
		s.withdrawWaitingFor(p.Spec.Holder, id)
	}
	return nil
}

// askNext asks the device for the first of what is kept that can be asked for, once
// nothing is before it. What can't be built now is passed over and stays kept.
func (s *CoreServer) askNext() {
	s.asking.Lock()
	defer s.asking.Unlock()
	s.settleAfterAdoption()
	s.keepMissedWithdrawals()
	if len(s.unsignedOwnEvents()) > 0 {
		return
	}
	rows := s.waitingRows() // the oldest first
	for _, row := range rows {
		if !s.stillAsked(waitingRow{ID: row.ID}) {
			continue
		}
		if row.Pending.Closed == "" {
			return
		}
		s.closeRequest(row.ID, SigningStatusRefused) // stopped before this was done
	}
	rows = slices.DeleteFunc(rows, func(r waitingRow) bool { return r.Pending.Kind != waitingBehind })
	slices.SortStableFunc(rows, func(a, b waitingRow) int { return s.groupOf(a.Pending) - s.groupOf(b.Pending) })
	for _, row := range rows {
		ask, summary, err := s.toSign(row.Pending)
		if err != nil {
			log.Printf("[grants] what is kept as %s can't be asked for now: %v", row.ID, err)
			if neverToAsk(err) {
				_ = s.DataStore.DeletePendingIssuance(row.ID)
			}
			s.recordTheAsking(row.Pending.Revokes, err)
			continue
		}
		ask.Now, ask.Place = row.Pending.Now, row.ID
		if err := s.ask(ask, summary); err != nil {
			log.Printf("[grants] what is kept as %s could not be asked for, and is asked for later: %v", row.ID, err)
			return
		}
		_ = s.DataStore.DeletePendingIssuance(row.ID)
		s.recordTheAsking(row.Pending.Revokes, nil)
		return
	}
}

// ask puts one thing before the device. Whatever was asked before to withdraw the
// same grant is done with.
func (s *CoreServer) ask(p pendingIssuance, summary string) error {
	detail := "Your key is on this device, so this waits for it here. What is shown is read from the credential itself."
	if p.Revocation != nil {
		detail = "Your Identity Agent says this was removed or replaced there. If you did not do that, refuse. " +
			"What the grant says is read from the credential itself."
		if s.gaveBack(p.Revokes) {
			detail = "Your Identity Agent says that this machine, approved only for a while, ended its own authorisation, " +
				"and is refused there already. Agree, and your published record says so too. " +
				"What the grant says is read from the credential itself."
		}
	}
	id, err := s.EnqueueSigningRequest(p.Spec.Issuer, p.Kind, summary, detail, p.interaction(), PresentationConsent)
	if err == nil {
		err = s.keepRow(id, p)
	}
	if err != nil || p.Revokes == "" {
		return err
	}
	for _, row := range s.waitingRows() {
		if row.ID != id && row.Pending.Revokes == p.Revokes && row.Pending.Revocation != nil {
			_ = s.DataStore.DeletePendingIssuance(row.ID)
			s.closeExpired(row.ID)
		}
	}
	return nil
}

// gaveBackKind marks a grant that the machine it was given to ended itself, so that
// the owner, asked to withdraw it, is not told to refuse what they did not do.
//
// Only handleGiveBackMyPermission leads to it, for the grant of the machine whose
// signature was checked, so no machine can have another's removal shown to the owner
// in these words.
const gaveBackKind = "gave-back"

// markGaveBack records whether the machine granted said is ending that grant itself.
func (s *CoreServer) markGaveBack(said string, itself bool) {
	if said == "" {
		return
	}
	id := gaveBackKind + "-" + said
	if !itself {
		if _, marked, _ := s.DataStore.GetPendingIssuance(id); marked {
			_ = s.DataStore.DeletePendingIssuance(id)
		}
	} else if err := s.keepRow(id, pendingIssuance{Kind: gaveBackKind}); err != nil {
		// It ends all the same: only the words the owner reads are the general ones.
		log.Printf("[grants] that grant %s was given back could not be recorded: %v", said, err)
	}
}

// gaveBack reports whether the machine granted said ended that grant itself, and is no
// longer here under it: after a stop halfway it is marked and still in force.
func (s *CoreServer) gaveBack(said string) bool {
	_, marked, err := s.DataStore.GetPendingIssuance(gaveBackKind + "-" + said)
	return err == nil && marked && s.noLongerHereUnder(said)
}

// errNothingToAsk is something kept that there is nothing to ask of the device
// for, now or later.
var errNothingToAsk = errors.New("there is nothing to ask of the device that holds the key")

// errDoesNotRest is a grant that the request it was asked for with does not carry,
// or no longer does: whoever made that request was withdrawn since, say.
var errDoesNotRest = errors.New("it does not rest on the request that asked for it")

// neverToAsk reports whether what failed so is dropped rather than tried again.
func neverToAsk(err error) bool {
	return errors.Is(err, errNothingToAsk) || errors.Is(err, errDoesNotRest) || errors.Is(err, errAlreadyAsked) || errors.Is(err, errNeverIssued) || errors.Is(err, errKeptDoesNotFit)
}

// toSign builds what the device is asked to sign for a row, on the key log as it
// is now, and the line shown for it.
func (s *CoreServer) toSign(p pendingIssuance) (pendingIssuance, string, error) {
	switch {
	case p.Revokes != "":
		return s.withdrawalToSign(p.Revokes)
	case p.AssetID != "":
		return s.approvalToSign(p.AssetID)
	}
	// An AI agent's grant stays kept until its approval has landed.
	if err := s.refuseWhileApprovalIsNotAsked(p.Spec.Holder, true); err != nil {
		return pendingIssuance{}, "", err
	}
	return s.grantToSign(p.Spec)
}

// grantToSign builds a grant, checked against the request it rests on; or, where
// the identity has no registry yet, the registry's inception, which has the
// grant's turn: the grant is kept again once that is signed.
func (s *CoreServer) grantToSign(spec grantSpec) (none pendingIssuance, summary string, err error) {
	kind := grantKindNamed(spec.Schema)
	if kind == nil {
		return none, "", fmt.Errorf("%w: no grant of the kind %q is issued here", errNothingToAsk, spec.Schema)
	}
	if err := s.mayWaitWithoutARequest(signingKindGrant, spec); err != nil {
		return none, "", err
	}
	if spec.RequestDigest != "" {
		if used, err := s.DataStore.CredentialRequestUsed(spec.RequestDigest); err != nil {
			return none, "", err
		} else if used {
			return none, "", fmt.Errorf("%w: this request already authorised a credential", errNothingToAsk)
		}
	}
	preparer, can := s.KeriDriver.(drivers.PreparedIssuer)
	if !can {
		return none, "", errKeyElsewhere
	}
	reg, err := s.DataStore.GetRegistryByIssuer(spec.Issuer)
	if err != nil || reg == nil || reg.VcpRawB64 == "" {
		p, err := preparer.PrepareRegistryInception(spec.Issuer)
		if err != nil {
			return none, "", err
		}
		shown, err := authorisation.WhatSigningRegisters(p.IxnRaw, p.VcpRaw)
		if err != nil {
			return none, "", err
		}
		return pendingIssuance{Kind: signingKindRegistry, Spec: spec, Registry: p}, summaryOf(shown), nil
	}
	p, err := preparer.PrepareCredentialInRegistry(spec.Issuer, spec.Claims, spec.Schema, spec.Holder, spec.Edges, reg.RegistrySAID)
	if err != nil {
		return none, "", fmt.Errorf("%s was not issued: %w", kind.Schema.Name, err)
	}
	if err := s.checkAuthorisationOf(p.AcdcRaw, spec.Issuer, "", "", spec.by()); err != nil {
		return none, "", fmt.Errorf("%s was not issued: %w: %w", kind.Schema.Name, errDoesNotRest, err)
	}
	shown, err := authorisation.WhatSigningGrants(p.IxnRaw, p.IssRaw, p.AcdcRaw)
	if err != nil {
		return none, "", err
	}
	return pendingIssuance{Kind: signingKindGrant, Spec: spec, Prepared: p}, summaryOf(shown), nil
}

// approvalToSign builds the approval of a delegated asset that waits for it.
func (s *CoreServer) approvalToSign(assetID string) (none pendingIssuance, summary string, err error) {
	if s.assetHandler == nil {
		return none, "", fmt.Errorf("no assets are held here")
	}
	a, ok, err := s.assetHandler.Store.GetAsset(assetID)
	if err != nil {
		return none, "", err
	}
	if !ok || !a.ApprovalPending {
		return none, "", fmt.Errorf("%w: %s waits for no approval", errNothingToAsk, assetID)
	}
	p, err := s.assetHandler.PrepareApprovalOf(a)
	if err != nil {
		return none, "", err
	}
	shown, err := authorisation.WhatSigningApproves(p.IxnRaw, p.DipRaw)
	if err != nil {
		return none, "", err
	}
	return pendingIssuance{Kind: signingKindDelegation, Spec: grantSpec{Issuer: p.Delegator}, Delegation: p, AssetID: a.ID},
		delegationSummaryOf(shown, a), nil
}

// withdrawalToSign builds the revocation of a grant that is not wanted here.
func (s *CoreServer) withdrawalToSign(said string) (none pendingIssuance, summary string, err error) {
	rec, err := s.DataStore.GetCredential(said)
	if err != nil {
		return none, "", err
	}
	if rec == nil {
		return none, "", fmt.Errorf("%w: no credential %s to withdraw", errNothingToAsk, said)
	}
	says := s.whatTheLogSaysOf(*rec)[said]
	// Already withdrawn in the key log, as the device signed it, though its
	// revocation event may not have reached here: revoked, and not asked again.
	if says.revoked && (rec.Status == credentialStatusWithdrawing || rec.Status == "revoked") {
		s.withdrawnInTheKeyLog(said)
		return none, "", fmt.Errorf("%w: the key log already withdraws it, so it is not waiting to be withdrawn", errAlreadyAsked)
	}
	// One recorded as revoked, whose revocation the key log does not hold,
	// stays recorded so and is asked for like any other.
	if !s.stillToWithdraw(rec, says) {
		return none, "", fmt.Errorf("%w: the grant is %q, not waiting to be withdrawn", errAlreadyAsked, rec.Status)
	}
	events, err := s.DataStore.GetEvents(rec.IssuerAID)
	if err != nil {
		return none, "", err
	}
	revoker, ok := s.KeriDriver.(drivers.PreparedRevoker)
	if !ok {
		return none, "", fmt.Errorf("this engine cannot prepare a revocation")
	}
	// The revocation names the issuance it revokes. The engine knows only those
	// made since it was started, so it is given it, as the key log anchors it:
	// that is the one everybody else reads, and it is there whatever the
	// grant's own record says.
	iss := issuanceAnchoredFor(events, said)
	if iss == "" {
		return none, "", errNeverIssued
	}
	var p *drivers.PreparedRevocation
	if s.alreadyRevoked(rec.RegistrySAID, said) {
		p, err = s.theKeptRevocation(rec, iss)
	} else {
		p, err = revoker.PrepareRevocation(rec.IssuerAID, said, rec.RegistrySAID, iss)
	}
	if err != nil {
		return none, "", err
	}
	acdc, err := base64.StdEncoding.DecodeString(rec.AcdcJson)
	if err != nil {
		return none, "", err
	}
	shown, err := authorisation.WhatSigningRevokes(p.IxnRaw, p.RevRaw, acdc)
	if err != nil {
		return none, "", err
	}
	return pendingIssuance{Kind: signingKindRevocation, Spec: grantSpec{Issuer: rec.IssuerAID}, Revocation: p, Revokes: said, RevokedAcdc: acdc},
		summaryOf(shown), nil
}
