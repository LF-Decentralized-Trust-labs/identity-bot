package server

import (
	"errors"
	"fmt"
	"net/http"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// An identity is never recorded on a device whose stored root seed does not
// derive the key that identity names (ADR-029 Amendment 10).
//
// The store writes a first identity record only behind a proof
// (store.RecordFirstIdentity), and only foundingproof.Check makes one. Every
// route here that brings an identity into being asks for it the same way,
// from the seed stored now, the identity's own key log as signed, and the
// declared kind of device: a founding the front end signs, a founding this
// Identity Agent signs, a machine founded by an exchange, and a log installed
// from the witnesses. A restore from an archive asks in the recovery package
// and in the store's database merge.

// proofThisSeedMakes is the proof that the root seed stored here makes the
// key the identity aid names, from its key log as signed, with path where its
// own keys are derived. It refuses with foundingproof.ErrSeedDoesNotMakeThisKey.
func (s *CoreServer) proofThisSeedMakes(aid string, log []drivers.SignedEventBytes, path backup.OwnKeyPath) (foundingproof.Proof, error) {
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if isNoRootSeed(err) {
		return foundingproof.Proof{}, fmt.Errorf("%w: no root seed is stored here", foundingproof.ErrSeedDoesNotMakeThisKey)
	}
	if err != nil {
		return foundingproof.Proof{}, fmt.Errorf("the root seed could not be read to check the identity against: %w", err)
	}
	return foundingproof.Check(foundingproof.Inputs{Kind: s.deviceKind(), Seed: seed, AID: aid, Log: log,
		Index: path.Index, Salt: path.Salt})
}

// recordAFounding keeps a founding event and the first record of the identity
// it founds, in one write, behind the proof: both are kept or neither is, and
// neither is kept where the stored seed does not make the founding's key.
func (s *CoreServer) recordAFounding(event store.EventRecord, state store.IdentityState, path backup.OwnKeyPath) error {
	proof, err := s.proofThisSeedMakes(state.AID, []drivers.SignedEventBytes{
		{RawB64: event.RawBytesB64, Sigs: event.ControllerSignatures()}}, path)
	if err != nil {
		return err
	}
	if err := s.DataStore.SaveRestoredIdentity([]store.EventRecord{event}, state, proof); err != nil {
		return err
	}
	s.anIdentityWasRecorded()
	return nil
}

// anIdentityWasRecorded is run once this Identity Agent holds an identity it
// did not hold before. A person's device enrols at its relay only from here.
func (s *CoreServer) anIdentityWasRecorded() {
	s.theRelayNoLongerWaits()
}

// seedDoesNotMakeThisKeyCode is the code of an identity, or a rotation, this
// device refuses because its stored root seed does not derive the key.
const seedDoesNotMakeThisKeyCode = foundingproof.Code

// refuseIfTheSeedDoesNotMakeTheKey answers 409 with that code where err is
// that refusal, and reports whether it did.
func refuseIfTheSeedDoesNotMakeTheKey(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		return false
	}
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error:   "This device's root seed does not make this identity's key",
		Details: err.Error(),
		Code:    seedDoesNotMakeThisKeyCode})
	return true
}
