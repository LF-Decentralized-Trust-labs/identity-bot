package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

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
	if err := s.refuseAFoundingOnWordsThatAreNotTwentyFour(); err != nil {
		return err
	}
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

// whatAnEventOfThisIdentityMustPass is the rule this core's store holds every
// establishment event added to its own identity's key log to
// (store.OwnEstablishmentRule), whichever route the event came by. On a
// person's device the stored seed makes the event's keys and the key it
// commits to (foundingproof.CheckAnOwnEstablishment). A machine's keys are
// rotated to its owners', so its events are held to no seed. A seed that
// cannot be read refuses the event.
func (s *CoreServer) whatAnEventOfThisIdentityMustPass(own store.IdentityState, raw []byte, establishmentsHeld int) error {
	if !s.isAPersonsDevice() {
		return nil
	}
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if isNoRootSeed(err) {
		return fmt.Errorf("%w: no root seed is stored here", foundingproof.ErrSeedDoesNotMakeThisKey)
	}
	if err != nil {
		return fmt.Errorf("the root seed could not be read to check the event against, so it was not added: %w", err)
	}
	defer clear(seed)
	return foundingproof.CheckAnOwnEstablishment(seed, own.DerivationIndex, own.FoundingSalt, raw, establishmentsHeld)
}

// refuseKeysThisSeedDoesNotDeriveNext refuses, on a person's device, a
// rotation of this core's own identity that the core is asked to build with
// keys its stored seed does not derive next.
func (s *CoreServer) refuseKeysThisSeedDoesNotDeriveNext(name, reveal, next string) error {
	if !s.isAPersonsDevice() || s.DataStore == nil {
		return nil
	}
	own, err := s.DataStore.GetIdentity()
	if err != nil {
		return fmt.Errorf("the identity held could not be read, so no rotation was built: %w", err)
	}
	if own == nil || !s.namesThisIdentity(name, own.AID) {
		return nil
	}
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if isNoRootSeed(err) {
		return fmt.Errorf("%w: no root seed is stored here", foundingproof.ErrSeedDoesNotMakeThisKey)
	}
	if err != nil {
		return fmt.Errorf("the root seed could not be read to check the rotation against, so none was built: %w", err)
	}
	defer clear(seed)
	return foundingproof.CheckTheKeysOfARotation(seed, own.DerivationIndex, own.FoundingSalt, own.KeyGeneration, reveal, next)
}

// namesThisIdentity reports whether name, an identifier or the name the
// engine knows a log by, is the identity this core holds.
func (s *CoreServer) namesThisIdentity(name, aid string) bool {
	if name == aid {
		return true
	}
	if s.KeriDriver == nil {
		return false
	}
	kel, err := s.KeriDriver.GetKel(name)
	return err == nil && kel != nil && kel.AID == aid
}

// errAFoundingNeedsTwentyFourWords refuses a founding on a person's device
// whose core holds a recovery phrase that is not 24 words.
var errAFoundingNeedsTwentyFourWords = errors.New("a new identity is founded on a recovery phrase of 24 words")

// aFoundingNeedsTwentyFourWordsCode is its stable code.
const aFoundingNeedsTwentyFourWordsCode = "a_new_identity_needs_24_words"

// refuseAFoundingOnWordsThatAreNotTwentyFour refuses a founding on a person's
// device where the recovery phrase this core holds is not 24 words. A new
// identity is founded on 24 words. This is the one place a phrase's length is
// held to that: wherever a phrase is read (a handover, a backup, a recovery)
// it is 12 or 24 words, so an identity already founded on 12 keeps working.
// Where the core holds no phrase there is nothing to count, and words that
// are held and cannot be read refuse the founding.
func (s *CoreServer) refuseAFoundingOnWordsThatAreNotTwentyFour() error {
	if !s.isAPersonsDevice() {
		return nil
	}
	phrase, err := secureenclave.LoadRecoveryPhrase(s.DataDir)
	switch {
	case err == nil:
	case errors.Is(err, secureenclave.ErrNoRecoveryPhrase):
		return nil
	default:
		return fmt.Errorf("the recovery phrase held here could not be read to see that it is 24 words, so nothing was founded: %w", err)
	}
	defer clear(phrase)
	if n := len(strings.Fields(string(phrase))); n != 24 {
		return fmt.Errorf("%w: the phrase held here is %d words", errAFoundingNeedsTwentyFourWords, n)
	}
	return nil
}

// refuseIfAFoundingNeedsTwentyFourWords answers 409 with that code where err
// is that refusal, and reports whether it did.
func refuseIfAFoundingNeedsTwentyFourWords(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, errAFoundingNeedsTwentyFourWords) {
		return false
	}
	jsonreply.Write(w, http.StatusConflict, ErrorResponse{
		Error:   "A new identity is founded on 24 words",
		Details: err.Error(),
		Code:    aFoundingNeedsTwentyFourWordsCode})
	return true
}
