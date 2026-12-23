package server

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/ownership"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// THE OWNER IDENTITY A DEVICE ANSWERS AN ORGANISATION AS.
//
// An organisation's key log names its owners, and that is the organisation's
// half of the relationship. The owner's half is that they agreed, and a device
// reads it from what only the owner could have made:
//
//   - their own key log anchors the organisation, as a founding owner's does;
//   - they signed, with their owner key, a rotation that names them, as every
//     owner brought in does, and the organisation's log carries that signature.
//
// A device restored from a copy made before the anchor has no record of it, and
// reads it from the witnesses of the owner's own key log.
//
// A device answers as an owner identity of its own only where both halves are
// there (ADR-030 Amendment 5, ADR-087).

// errNeverAgreedToOwn is what a person is told where an organisation's log
// names them and they did not agree.
var errNeverAgreedToOwn = errors.New("This organisation names you as an owner, and nothing shows that you agreed to own it, so nothing was sent.")

// errAgreementNotRead is what they are told where the witnesses of their own
// key log, which may show that they did, cannot be read now.
var errAgreementNotRead = errors.New("This organisation names you as an owner. Whether you agreed to own it could not be read from the witnesses of your own key log, so nothing was sent. Try again later.")

// theOwnerIdentityThatAgreed is the owner identity this device holds, and has
// not given up, that the verified log of the organisation aid names as an
// owner now and that agreed to own it. records are the log's events as signed,
// and kel their fields. It never mints one. It answers "" where the log names
// none this device holds, and errNeverAgreedToOwn where it does and none of
// them agreed.
func (s *CoreServer) theOwnerIdentityThatAgreed(aid string, records, kel []map[string]interface{}) (string, error) {
	owners, err := drivers.OwnersFromKEL(kel)
	if err != nil {
		return "", err
	}
	held, err := s.DataStore.MachineOwnerIdentities()
	if err != nil {
		return "", err
	}
	named := slices.DeleteFunc(held, func(id store.MachineOwnerIdentity) bool {
		return id.GivenUpFor != "" || !slices.Contains(owners, id.AID)
	})
	if len(named) == 0 {
		return "", nil
	}
	return s.whichAgreed(named, aid, records, kel)
}

// whichAgreed is the first of named that agreed to own the organisation aid,
// or errNeverAgreedToOwn, or errAgreementNotRead. What this device holds is read for all of them
// before any witness is asked.
func (s *CoreServer) whichAgreed(named []store.MachineOwnerIdentity, aid string, records, kel []map[string]interface{}) (string, error) {
	for _, id := range named {
		if agreed, err := s.thisOwnerAgreed(id, aid, records, kel); err != nil {
			return "", err
		} else if agreed {
			return id.AID, nil
		}
	}
	// Side by side, so a witness that does not answer is waited for once.
	anchored, unread := make([]bool, len(named)), make([]error, len(named))
	var reads sync.WaitGroup
	for i, id := range named {
		reads.Go(func() { anchored[i], unread[i] = s.itsWitnessedLogAnchors(id, aid) })
	}
	reads.Wait()
	if i := slices.Index(anchored, true); i >= 0 {
		return named[i].AID, nil
	}
	if err := errors.Join(unread...); err != nil {
		log.Printf("[owners] whether an owner here agreed to own %s could not be read: %v", aid, err)
		return "", errAgreementNotRead
	}
	return "", errNeverAgreedToOwn
}

// aNamedOwnerAgreed is nil where the verified log of the organisation aid does
// not name owner as an owner now, as it does not yet name somebody being
// brought in, or names them and they agreed to own it; errNeverAgreedToOwn
// where it names them and they did not.
func (s *CoreServer) aNamedOwnerAgreed(owner, aid string, records, kel []map[string]interface{}) error {
	owners, err := drivers.OwnersFromKEL(kel)
	if err != nil || !slices.Contains(owners, owner) {
		return err
	}
	id, known, err := s.DataStore.MachineOwnerIdentity(owner)
	if err != nil {
		return err
	}
	if !known {
		return errNeverAgreedToOwn
	}
	_, err = s.whichAgreed([]store.MachineOwnerIdentity{id}, aid, records, kel)
	return err
}

// itsWitnessedLogAnchors is whether id's own key log, as the store keeps it and
// its witnesses hold it, anchors the organisation aid, where this device has no
// record of what it anchors. An owner identity anchors one Identity Agent, so
// the first anchor decides.
func (s *CoreServer) itsWitnessedLogAnchors(id store.MachineOwnerIdentity, aid string) (bool, error) {
	if id.AnchoredM != "" || id.DuplicitousAt != nil {
		return false, nil
	}
	events, err := s.DataStore.GetEvents(id.AID)
	if err != nil || len(events) == 0 {
		return false, err
	}
	kept := ownLogForVerification(events)
	held, err := s.readTheWitnessedLog(id.AID, kept, witnessThresholdOfHeld(events), len(events))
	if err != nil {
		return false, fmt.Errorf("the witnesses of %s: %w", id.AID, err)
	}
	for _, rec := range slices.Concat(kept, held.beyond) {
		b64, _ := rec["raw_bytes_b64"].(string)
		raw, err := drivers.DecodeRawBytes(b64)
		if err != nil {
			continue
		}
		if ev, err := keri.ParseEvent(raw); err != nil || ev.Ilk != "ixn" {
			continue
		}
		if anchor, err := ownership.TheAnchorIn(raw); err == nil {
			return anchor.Identifier == aid, nil
		}
	}
	return false, nil
}

// thisOwnerAgreed is whether what this device holds shows that id, an owner
// identity of its own, agreed to own the organisation aid, whose verified log
// is records, with fields kel.
//
// A signature counts only by a key this device makes for id, and only over a
// rotation that lists that key as id's.
func (s *CoreServer) thisOwnerAgreed(id store.MachineOwnerIdentity, aid string, records, kel []map[string]interface{}) (bool, error) {
	if id.AnchoredM != "" {
		return id.AnchoredM == aid, nil
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return false, fmt.Errorf("no root seed on this device: %w", err)
	}
	defer clear(root)
	made := map[string]bool{}
	for g := range uint32(len(kel) + ownerKeySearchPastTheLast) {
		key, err := ownerKeyAt(root, id.AID, g)
		if err != nil {
			return false, err
		}
		made[iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))] = true
		zero(key)
	}
	for i, rec := range records {
		if t, _ := kel[i]["t"].(string); t != "rot" && t != "drt" {
			continue
		}
		// Whose key it is needs the whole log up to here, so that is read only
		// for an event such a key signed.
		keys, _ := kel[i]["k"].([]interface{})
		if !slices.ContainsFunc(keys, func(k interface{}) bool {
			key, _ := k.(string)
			return made[key] && isSignedWith(rec, key)
		}) {
			continue
		}
		owners, err := drivers.OwnersWithKeys(kel[:i+1])
		if err != nil {
			return false, err
		}
		for _, o := range owners {
			if o.AID == id.AID && made[o.Key] && isSignedWith(rec, o.Key) {
				return true, nil
			}
		}
	}
	return false, nil
}

// isSignedWith is whether one of the signatures rec carries over its event is
// by key.
func isSignedWith(rec map[string]interface{}, key string) bool {
	b64, _ := rec["raw_bytes_b64"].(string)
	raw, err := drivers.DecodeRawBytes(b64)
	if err != nil {
		return false
	}
	pub, err := login.DecodeVerkey(key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	return slices.ContainsFunc(drivers.RecordSignatures(rec), func(sig string) bool {
		read, err := drivers.ReadControllerSignature(sig)
		return err == nil && ed25519.Verify(pub, raw, read.Raw)
	})
}
