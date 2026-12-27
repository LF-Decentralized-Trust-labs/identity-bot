package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"

	"identity-agent-core/drivers"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// A machine's removal is sent until every witness holds it, and the owner is
// told how many do.
//
// Removing a machine stops it here at once. What stops it on another copy of
// this Identity Agent's data is the event in the identity's key log that
// anchors the revocation of its Controller Grant, read from the witnesses
// (a_machine_is_admitted_only_on_the_witnessed_log.go). So a removal is
// finished only once the witnesses hold that event, and the more of them do,
// the fewer have to answer for another copy to learn of it.
//
//   - Every pass that sends the identity's key log sends it to every witness
//     the log names, and goes on for each until that one holds the log's last
//     event (witness.BringUpToDate), however many already do. Nothing stops at
//     the threshold.
//   - Taking the machine off the list and recording that its grant is to be
//     withdrawn are one write (controllerGrants.Revoke), so a removal is never
//     lost between the two.
//   - A removal that is not in the key log, because it could not be written when
//     the machine was removed or because a rotation has superseded its event,
//     is written into it on a later tick (recordRemovalsNotInTheLog). Until
//     then there is nothing to send.
//   - DELETE /api/controllers/{aid} answers where the removal stands at that
//     moment, and GET /api/controllers lists every removal with where it
//     stands now.

// Where a removal stands, before its witnesses are counted.
const (
	// removalInTheLog is a removal whose revocation the key log anchors: its
	// witnesses can hold it.
	removalInTheLog = "recorded"
	// removalNotInTheLog is one whose revocation is not in the key log: it could
	// not be written yet, or a rotation has superseded its event. It is tried on
	// every tick, except a superseded one while the key is on another device
	// (recordRemovalsNotInTheLog).
	removalNotInTheLog = "not_recorded"
	// removalWaitsForTheDevice is one whose revocation is signed on another
	// device, which holds the identity's key and has not signed it yet.
	removalWaitsForTheDevice = "waiting_for_device"
	// removalHasNoGrant is the removal of a machine that held no grant in the
	// key log, so there is no revocation for a witness to hold.
	removalHasNoGrant = "no_grant"
)

// machineRemoval is a removed machine and who holds its removal.
type machineRemoval struct {
	ControllerAID string `json:"controller_aid"`
	Label         string `json:"label,omitempty"`
	// Credential is the machine's grant, whose revocation the removal is.
	Credential string `json:"credential,omitempty"`
	State      string `json:"state"`
	// Withdrawal is where the asking stands while the removal waits for the
	// device that holds the key: waiting, queued, refused, expired or
	// not_asked, as grants_withdrawing says it.
	Withdrawal string `json:"withdrawal,omitempty"`
	// Held is who holds the removal, only where it is in the key log and the
	// log says who its witnesses are.
	Held *removalHeld `json:"held,omitempty"`

	at int // the event's place in the key log
}

// removalHeld counts the witnesses that hold a removal. The witnesses are
// those the key log named where the removal stands in it.
type removalHeld struct {
	// By is how many hold it, Of how many the log names, and Threshold how
	// many the log asks for. Of is 0 where the identity names no witness, and
	// then nothing outside this Identity Agent holds the removal.
	By        int `json:"by"`
	Of        int `json:"of"`
	Threshold int `json:"threshold"`
	// ByAll is that every one of them holds it.
	ByAll bool `json:"by_all"`
	// WaitingFor is the keys of those that do not yet.
	WaitingFor []string `json:"waiting_for"`
	// Replaced is those of WaitingFor the key log no longer names: a rotation
	// since took them out, so they may never hold it.
	Replaced []string `json:"replaced"`
}

// removals is each machine removed from this identity and not listed since,
// the newest removal first. A machine removed more than once is given by the
// removal furthest from being held: one not in the key log yet, or else its
// last, since a witness that holds that one holds those before it.
func (s *CoreServer) removals() ([]machineRemoval, error) {
	if s.DataStore == nil {
		return nil, nil
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil {
		return nil, fmt.Errorf("the identity's record could not be read: %w", err)
	}
	if identity == nil {
		return nil, nil
	}
	grants, err := s.withdrawnControllerGrants(identity.AID)
	if err != nil || len(grants) == 0 {
		return nil, err
	}
	inTheLog, err := s.whatTheLogSaysOfCredentials(identity.AID)
	if err != nil {
		return nil, err
	}
	byMachine := map[string]machineRemoval{}
	for _, c := range grants {
		if _, listed, err := s.controllers().Get(c.HolderAID); err != nil {
			return nil, fmt.Errorf("which machines may act for this identity could not be read: %w", err)
		} else if listed {
			continue // granted again: what was withdrawn was an earlier grant
		}
		r := machineRemoval{ControllerAID: c.HolderAID, Label: labelOfGrant(c), Credential: c.SAID, at: -1}
		at, ok := inTheLog.revokedAt[c.SAID]
		switch {
		case ok:
			r.State, r.at = removalInTheLog, at
		case c.Status == credentialStatusWithdrawing || (s.withdrawnByTheDevice(&c) && inTheLog.issued[c.SAID]):
			r.State, r.Withdrawal = removalWaitsForTheDevice, s.withdrawalState(c.SAID)
		case isInARegistry(c) && inTheLog.issued[c.SAID]:
			r.State = removalNotInTheLog
		default:
			r.State = removalHasNoGrant
		}
		if was, had := byMachine[c.HolderAID]; !had || (was.at >= 0 && (r.at < 0 || r.at > was.at)) {
			byMachine[c.HolderAID] = r
		}
	}
	out := make([]machineRemoval, 0, len(byMachine))
	var places []int
	for _, r := range byMachine {
		out = append(out, r)
		if r.at >= 0 {
			places = append(places, r.at)
		}
	}
	if s.WitnessService != nil && len(places) > 0 {
		events := s.signedEventsOf(identity.AID)
		if len(events) == 0 {
			return nil, fmt.Errorf("the key log kept here could not be read, so who holds a removal is not known")
		}
		last := len(events) - 1
		holders := s.WitnessService.HoldersOf(identity.AID, events, append(places, last))
		now, known := holders[last]
		for i := range out {
			if h, ok := holders[out[i].at]; ok && out[i].at >= 0 {
				out[i].Held = heldBy(h)
				for _, key := range out[i].Held.WaitingFor {
					if known && !slices.Contains(now.Named, key) {
						out[i].Held.Replaced = append(out[i].Held.Replaced, key)
					}
				}
			}
		}
	}
	// One not in the log yet comes first, then the latest in the log.
	slices.SortFunc(out, func(a, b machineRemoval) int {
		if (a.at < 0) != (b.at < 0) {
			if a.at < 0 {
				return -1
			}
			return 1
		}
		if a.at != b.at {
			return b.at - a.at
		}
		return strings.Compare(a.ControllerAID, b.ControllerAID)
	})
	return out, nil
}

func heldBy(h witness.EventHolders) *removalHeld {
	out := &removalHeld{By: len(h.Holding), Of: len(h.Named), Threshold: h.Threshold,
		ByAll: len(h.Named) > 0 && len(h.Holding) == len(h.Named), WaitingFor: []string{}, Replaced: []string{}}
	for _, key := range h.Named {
		if !slices.Contains(h.Holding, key) {
			out.WaitingFor = append(out.WaitingFor, key)
		}
	}
	return out
}

// removalOf is where the removal of one machine stands, for whoever has just
// asked for it.
func (s *CoreServer) removalOf(controllerAID string) (machineRemoval, error) {
	all, err := s.removals()
	if err != nil {
		return machineRemoval{}, err
	}
	for _, r := range all {
		if r.ControllerAID == controllerAID {
			return r, nil
		}
	}
	return machineRemoval{ControllerAID: controllerAID, State: removalHasNoGrant}, nil
}

// withdrawnControllerGrants is every Controller Grant issuer issued that is
// withdrawn: revoked, waiting for the device that holds the key to revoke it,
// or the grant of a machine removed since that is not marked yet.
func (s *CoreServer) withdrawnControllerGrants(issuer string) ([]store.CredentialRecord, error) {
	// Read before the credentials: one marked between the two reads is found
	// by its status.
	unmarked, err := s.controllers().Removed()
	if err != nil {
		return nil, err
	}
	all, err := s.DataStore.GetCredentials()
	if err != nil {
		return nil, fmt.Errorf("the credentials on record could not be read: %w", err)
	}
	removed := map[string]bool{}
	for _, g := range unmarked {
		removed[g.CredentialSAID] = true
	}
	var out []store.CredentialRecord
	for _, c := range all {
		if c.IssuerAID == issuer && schemas.IsControllerGrantSchema(c.SchemaSAID) &&
			(c.Status == "revoked" || c.Status == credentialStatusWithdrawing || removed[c.SAID]) {
			out = append(out, c)
		}
	}
	return out, nil
}

// whatTheLogSaysOfCredentials is what aid's kept key log anchors of each
// credential.
type whatTheLogSaysOfCredentials struct {
	// issued is those whose issuance it anchors.
	issued map[string]bool
	// revokedAt is, by credential, the place of the first event that anchors a
	// later event of it than its issuance: its revocation
	// (recordWhatTheSealsRevoke).
	revokedAt map[string]int
}

func (s *CoreServer) whatTheLogSaysOfCredentials(aid string) (whatTheLogSaysOfCredentials, error) {
	out := whatTheLogSaysOfCredentials{issued: map[string]bool{}, revokedAt: map[string]int{}}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return out, fmt.Errorf("the key log kept here could not be read: %w", err)
	}
	for _, ev := range events {
		// The event as it is stored: one kept by an early version has no
		// published bytes beside it.
		var body struct {
			A []json.RawMessage `json:"a"`
		}
		if json.Unmarshal([]byte(ev.EventJSON), &body) != nil {
			return out, fmt.Errorf("event %d of the key log kept here could not be read", ev.SequenceNumber)
		}
		for _, said := range store.LaterEventsAnchored(body.A) {
			if _, had := out.revokedAt[said]; !had {
				out.revokedAt[said] = ev.SequenceNumber
			}
		}
		for _, a := range body.A {
			if of, place, _ := store.EventSealIn(a); place == "0" {
				out.issued[of] = true
			}
		}
	}
	return out, nil
}

// labelOfGrant is the name the owner gave the machine, as its grant says it,
// or empty where the grant cannot be read.
func labelOfGrant(c store.CredentialRecord) string {
	raw, err := base64.StdEncoding.DecodeString(c.AcdcJson)
	if err != nil {
		raw = []byte(c.AcdcJson) // kept as the text it was taken in as
	}
	var acdc struct {
		A struct {
			Label string `json:"label"`
		} `json:"a"`
	}
	_ = json.Unmarshal(raw, &acdc)
	return acdc.A.Label
}

// removalsNotInTheLog is each withdrawn Controller Grant whose revocation could
// be written into aid's key log here and is not in it. One on its way from the
// device that holds the key is not among them (askAgainForWithdrawals), nor is
// one whose issuance is not in the log either: that log grants nothing.
func (s *CoreServer) removalsNotInTheLog(aid string) ([]store.CredentialRecord, error) {
	grants, err := s.withdrawnControllerGrants(aid)
	if err != nil || len(grants) == 0 {
		return nil, err
	}
	inTheLog, err := s.whatTheLogSaysOfCredentials(aid)
	if err != nil {
		return nil, err
	}
	var out []store.CredentialRecord
	for _, c := range grants {
		if _, ok := inTheLog.revokedAt[c.SAID]; !ok && c.Status == "revoked" && isInARegistry(c) && inTheLog.issued[c.SAID] {
			out = append(out, c)
		}
	}
	return out, nil
}

// isInARegistry is whether a credential was issued into a registry the key log
// anchors, so its revocation is an event there. One issued before there were
// registries has none to write.
func isInARegistry(c store.CredentialRecord) bool { return c.RegistrySAID != "" && c.IssSAID != "" }

// markTheRemovals marks the grant of each machine whose removal was recorded
// and whose grant could not be marked withdrawn then (Revoke), so that it is
// withdrawn like any other from here on.
func (s *CoreServer) markTheRemovals() {
	left, err := s.controllers().Removed()
	if err != nil {
		log.Printf("[controller] removals still to be recorded could not be read: %v", err)
	}
	if len(left) == 0 {
		return
	}
	s.grantsMu.Lock()
	defer s.grantsMu.Unlock()
	for _, g := range left {
		rec, err := s.DataStore.GetCredential(g.CredentialSAID)
		switch {
		case err != nil:
			continue
		case rec != nil && rec.Status == "issued" && s.withdrawnByTheDevice(rec):
			s.withdrawOrSay(g.CredentialSAID)
		case rec != nil && rec.Status == "issued":
			if err := s.DataStore.UpdateCredentialStatus(g.CredentialSAID, "revoked"); err != nil {
				log.Printf("[controller] the grant of %s, a machine that was removed, could not be marked withdrawn: %v", g.ControllerAID, err)
				continue
			}
			s.credentialWithdrawn("a credential was revoked")
		}
		s.forgetTheRemovalOnceMarked(g.CredentialSAID)
	}
}

// forgetTheRemovalOnceMarked drops the recorded removal of the machine granted
// said once the grant's own record says it is withdrawn, or there is none.
func (s *CoreServer) forgetTheRemovalOnceMarked(said string) {
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || (rec != nil && rec.Status == "issued") {
		return
	}
	if err := s.controllers().ForgetRemoval(said); err != nil {
		log.Printf("[controller] the removal recorded for grant %s is done and could not be dropped: %v", said, err)
	}
}

// recordRemovalsNotInTheLog writes into the key log each removal that is not in
// it: one that could not be written when it was made, since a machine is
// removed at once whether or not its revocation can be written then
// (revokeController), and one whose event a rotation has since superseded. No
// witness can show either.
//
// It writes only once the witnesses, asked now, hold nothing the log kept here
// does not. Nobody is waiting for this event, so it is not made at a place
// where the witnesses may already hold another, and a removal they hold
// already is taken up instead of being made twice. Witnesses that cannot be read
// put the removal off and nothing else: whether machines are admitted is for the
// checks made for that (keepTheLogLevel).
func (s *CoreServer) recordRemovalsNotInTheLog() {
	if s.DataStore == nil || s.KeriDriver == nil {
		return
	}
	if s.recoveryService().MayBePutBack() {
		return // by itself this would leave a person unable to abandon the recovery
	}
	s.markTheRemovals()
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return
	}
	left, err := s.removalsNotInTheLog(identity.AID)
	if err != nil || len(left) == 0 {
		return
	}
	if err := s.keyCanSign(); errors.Is(err, errKeyElsewhere) {
		s.askTheDeviceForRemovals(left)
		return
	} else if err != nil {
		return
	}
	s.level.checking.Lock()
	err = s.takeInWhatTheWitnessesHoldBeyond()
	s.level.checking.Unlock()
	if err != nil {
		log.Printf("[controller] %d removal(s) wait to be written into the key log until the witnesses can be read: %v", len(left), err)
		return
	}
	if left, err = s.removalsNotInTheLog(identity.AID); err != nil {
		return
	}
	for _, c := range left {
		if err := s.recordTheRemoval(c); err != nil {
			log.Printf("[controller] the removal of %s is still not in the key log: %v", c.HolderAID, err)
			continue
		}
		log.Printf("[controller] the removal of %s, which was not in the key log, is in it now", c.HolderAID)
	}
}

// askTheDeviceForRemovals asks the device that holds the identity's key for
// each revocation that was to be written here before the key moved there. Where
// it is made and kept already, it is that one (theKeptRevocation). One the device
// refused is left to the owner (handleAskAgainToWithdraw).
func (s *CoreServer) askTheDeviceForRemovals(left []store.CredentialRecord) {
	for _, c := range left {
		if s.withdrawalState(c.SAID) == "refused" {
			continue
		}
		if err := s.DataStore.UpdateCredentialStatus(c.SAID, credentialStatusWithdrawing); err != nil {
			log.Printf("[controller] the removal of %s could not be asked of the device that holds the key: %v", c.HolderAID, err)
		}
	}
	s.askAgainForWithdrawals()
}

// recordTheRemoval writes a withdrawn grant's revocation into the key log. One
// whose revocation is kept, and whose anchor is no longer in the log, is
// anchored again as it is: a credential is revoked once, by one event.
func (s *CoreServer) recordTheRemoval(c store.CredentialRecord) error {
	if !s.alreadyRevoked(c.RegistrySAID, c.SAID) {
		_, err := s.revokeIssuedCredential(&c)
		return err
	}
	events, err := s.DataStore.GetCredentialTEL(c.RegistrySAID, c.SAID)
	if err != nil || len(events) == 0 {
		return fmt.Errorf("the revocation kept here could not be read: %v", err)
	}
	seal, err := drivers.EventSeal(c.SAID, strconv.FormatInt(int64(events[len(events)-1].Seq), 16), events[len(events)-1].SAID)
	if err != nil {
		return err
	}
	keeper, ok := s.KeriDriver.(drivers.KELKeeper)
	if !ok {
		return fmt.Errorf("this engine cannot keep its key log")
	}
	s.engineSigns()
	_, err = keeper.InteractKept(c.IssuerAID, []interface{}{seal}, func(k drivers.KELKeep) error {
		var body map[string]interface{}
		if err := json.Unmarshal(k.Raw, &body); err != nil {
			return err
		}
		rec, err := s.ownInteractionRecord(c.IssuerAID, body, base64.StdEncoding.EncodeToString(k.Raw), k.SN, k.Signature)
		if err != nil {
			return err
		}
		return s.keepAnOwnEntry(func() error { return s.DataStore.SaveEvent(rec) })
	})
	return err
}
