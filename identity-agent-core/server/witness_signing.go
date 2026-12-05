package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"identity-agent-core/witness"
	"path/filepath"
	"sync"

	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/keyderivation"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
)

// The key this agent witnesses with.
//
// A receipt exists so that a third party can check it. Until now the agent
// produced one by hashing the receipt it had just written and calling the
// result a signature — a value derived entirely from public data, which anybody
// holding the event could compute and nobody could distinguish from a genuine
// one. The witness was doing real work (refusing gaps, refusing a second event
// at a sequence number it had already seen) and then attesting to none of it.
//
// It cannot sign as the agent's own identity: on a computer that identity's key
// is derived on the owner's device from their recovery phrase and never reaches
// the agent, so the agent has nothing to sign with. Reaching for it here is what
// produced the stub in the first place.
//
// KERI's own convention answers both halves. A witness is named by a
// NON-TRANSFERABLE identifier, which is its verifying key carrying a prefix. So
// the agent can hold this key itself, and a verifier needs nothing but the
// identifier already written in the key event to check the signature — no
// fetch, no address, nothing that can answer wrongly.
//
// Made from the root seed and 32 random bytes of its own (the key derivation
// contract's purpose 5), kept in this file, which no backup carries. A restore
// never brings a witnessing key back: a witness restored from a backup has
// forgotten what it saw after the backup was made, and with its old key could
// receipt a second event at a place it had already receipted. So a restored
// Identity Agent is a new witness, and whoever named the old one names it
// again (ADR-089 Amendment 1).

type witnessKeyRecord struct {
	// AID is the non-transferable identifier — the public key with its prefix.
	AID string `json:"aid"`
	// Scheme says how the key is made (ADR-089 Amendment 1): 0, the earlier
	// tree at Index; 1, the key derivation contract's purpose 5 from the 32
	// random bytes in BytesB64. Written always.
	Scheme int `json:"scheme"`
	// Index is the branch of the root seed a scheme 0 key came from. Recorded
	// so the same key is derived again rather than a new one being made, which
	// would silently retire every receipt already issued.
	Index int `json:"index"`
	// BytesB64 is a scheme 1 key's 32 bytes. This file is never carried in a
	// backup: a restored Identity Agent is a new witness, with new bytes.
	BytesB64 string `json:"bytes_b64,omitempty"`
}

var witnessKeyMu sync.Mutex

func (s *CoreServer) witnessKeyPath() string {
	return filepath.Join(s.DataDir, "witness_signing.json")
}

// witnessSigningKey returns the seed and identifier this agent witnesses with,
// allocating them on first use.
//
// The key is made once this Identity Agent has an identity: one with none
// witnesses for nobody. A person's device makes no key before its identity is
// recorded, and a machine's own seed may yet be replaced by a restore while it
// holds no identity (a_restore_replaces_a_machines_own_seed.go), which would
// leave a witnessing key no stored seed derives.
func (s *CoreServer) witnessSigningKey() (seed []byte, aid string, err error) {
	witnessKeyMu.Lock()
	defer witnessKeyMu.Unlock()

	rootSeed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return nil, "", fmt.Errorf("no key material to witness with: %w", err)
	}

	var rec witnessKeyRecord
	found, rerr := readKeptRecord(s.witnessKeyPath(), "the record of this Identity Agent's witnessing key",
		"this Identity Agent cannot witness", coretypes.ErrKeysUnavailable, &rec)
	if rerr != nil {
		return nil, "", rerr
	}
	if found && rec.AID != "" {
		seed, derr := witnessSeedOf(rootSeed, rec)
		if derr != nil {
			return nil, "", fmt.Errorf("could not derive the witnessing key: %w", derr)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if got := iacrypto.NonTransferableAIDQB64(pub); got != rec.AID {
			return nil, "", fmt.Errorf(
				"the recorded witnessing key no longer derives from this agent's seed, so its "+
					"receipts would verify against nothing (recorded %s, derived %s)", rec.AID, got)
		}
		return seed, rec.AID, nil
	}

	if s.DataStore == nil {
		return nil, "", fmt.Errorf("no store to record a witnessing key's draw in")
	}
	if s.unclaimed() {
		return nil, "", fmt.Errorf("this Identity Agent has no identity yet, and makes its " +
			"witnessing key once it has one")
	}
	// Not while a restore is under way: the key is drawn after the restored
	// table of draws is in, and a restore put back takes this record with it.
	if s.aRecoveryIsNotYetLive() {
		return nil, "", fmt.Errorf("%w: a restore onto this Identity Agent is not yet live, and its "+
			"witnessing key is made once it is", coretypes.ErrKeysUnavailable)
	}
	// Drawn, and a repeat refused outright: a witness whose key repeated
	// another's could receipt as that witness.
	drawn, derr := s.drawForAKey(keyderivation.Witnessing, false)
	if derr != nil {
		return nil, "", fmt.Errorf("could not make the witnessing key: %w", derr)
	}
	rec = witnessKeyRecord{Scheme: 1, BytesB64: base64.StdEncoding.EncodeToString(drawn)}
	seed, derr = witnessSeedOf(rootSeed, rec)
	if derr != nil {
		return nil, "", fmt.Errorf("could not derive the witnessing key: %w", derr)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	rec.AID = iacrypto.NonTransferableAIDQB64(pub)
	if rec.AID == "" {
		return nil, "", fmt.Errorf("could not encode the witnessing identifier")
	}

	data, _ := json.Marshal(rec)
	if werr := atomicfile.Write(s.witnessKeyPath(), data, 0600); werr != nil {
		return nil, "", fmt.Errorf("could not record the witnessing key: %w", werr)
	}
	return seed, rec.AID, nil
}

// witnessSeedOf is the seed of a recorded witnessing key, by its scheme. A
// record of scheme 0 with no index is damaged, and is never read at index 0.
func witnessSeedOf(rootSeed []byte, rec witnessKeyRecord) ([]byte, error) {
	switch rec.Scheme {
	case 0:
		if rec.Index <= 0 {
			return nil, fmt.Errorf("the record names neither a scheme nor an index")
		}
		return backup.DerivePairwiseSeed(rootSeed, rec.Index, 0)
	case 1:
		b, err := base64.StdEncoding.DecodeString(rec.BytesB64)
		if err != nil {
			return nil, fmt.Errorf("the record's bytes are unreadable: %w", err)
		}
		key, err := keyderivation.Ed25519Key(rootSeed, keyderivation.Witnessing, 0, b, 0)
		if err != nil {
			return nil, err
		}
		return append([]byte(nil), key.Seed()...), nil
	}
	return nil, fmt.Errorf("the record is of key scheme %d, which this build does not know", rec.Scheme)
}

// signWitnessReceipt signs a short statement as this agent's witnessing
// identity: a tip statement or an answer to a witness request. It does not sign
// receipts of events; signWitnessEventReceipt does, in the form keripy reads.
func (s *CoreServer) signWitnessReceipt(said string) (witnessAID, cesrSig string, err error) {
	if said == "" {
		return "", "", fmt.Errorf("there is no event to receipt")
	}
	seed, aid, err := s.witnessSigningKey()
	if err != nil {
		return "", "", err
	}
	sig, err := login.SignString(said, seed)
	if err != nil {
		return "", "", fmt.Errorf("could not sign the receipt: %w", err)
	}
	return aid, sig, nil
}

// signWitnessEventReceipt receipts a key event as this agent's witnessing
// identity, in the form keripy's Hab.witness makes: an indexed signature over
// the serialised event, indexed by this witness's place in the controller's
// witness list. It refuses when this witness is not in the list, as keripy does.
func (s *CoreServer) signWitnessEventReceipt(rawEvent []byte, designated []string) (witnessAID, cesrSig string, err error) {
	seed, aid, err := s.witnessSigningKey()
	if err != nil {
		return "", "", err
	}
	at := drivers.WitnessPosition(designated, aid)
	if at < 0 {
		return "", "", witness.ErrNotDesignated
	}
	sig, err := drivers.SignEventReceipt(rawEvent, seed, at)
	if err != nil {
		return "", "", err
	}
	return aid, sig, nil
}
