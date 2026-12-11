package recovery

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"

	"identity-agent-core/backup"
	"identity-agent-core/foundingproof"
	"identity-agent-core/store"
)

// OpenRequest mirrors backup.OpenRequest for archive decryption.
type OpenRequest struct {
	Mnemonic   string
	Passphrase string
	BIP39Seed  []byte
	// Shares are what the holders returned, keyed by holder id.
	//
	// An archive protected by shares does not open without enough of them, so
	// this has to reach all the way down. Leaving it off meant every path
	// above backup — verifying, starting a session, activating — refused a
	// split archive and reported it as a failure, which made the session, the
	// cancel window and the duress gate unreachable for exactly the archives
	// this design was built for.
	Shares map[string][]byte
}

// RestoredPayload is the decrypted, integrity-checked content of a .iab archive.
type RestoredPayload struct {
	Manifest  backup.Manifest
	Bundle    *backup.PayloadBundle
	Identity  *store.IdentityState
	Contacts  []ContactPairwiseExpectation
	KelEvents []store.EventRecord

	// signedBy is the key of the archive's identity whose signature on the
	// archive checked, at the last event of the key log the archive carries
	// (backup.OpenSigned). Empty where an owner's device opened the archive,
	// whose signature the machine checks against the witnessed log.
	signedBy string
	// wordsSeed is the seed the recovery words that opened this archive
	// produce. Kept to tell what the archive's root seed is: the same seed for
	// a person's own identity, and a machine's own for an Identity Agent with
	// owners, which nobody's words reproduce.
	wordsSeed []byte
	// openedWithTwentyFourWords is that wordsSeed was made here from the
	// recovery words themselves, which are taken only as 24 words of BIP39's
	// list whose checksum matches, and not handed over as a seed, whose
	// words' count nothing shows.
	openedWithTwentyFourWords bool
	// wordsOpenASealedSlot is whether the words' seal key unwraps one of the
	// archive's sealed_x25519_v1 slots: whether whoever restores is one of the
	// recipients the archive was sealed to.
	wordsOpenASealedSlot bool
	// openedByAnOwnersDevice is that an owner's device opened this archive
	// with its own key and approved its restore (RestoreApproved).
	openedByAnOwnersDevice bool
	// wordsSealKey is the public half of the key the words gave that
	// unwrapped a sealed slot: their own, or one of their owner identities'.
	wordsSealKey []byte
	// wordsSealOwnerBytes are the owner bytes the slot the words opened
	// carries, nil where it was the words' own key.
	wordsSealOwnerBytes []byte
	// wasSplit is that holders' shares were needed to open this archive.
	wasSplit bool
	// sessionID is the recovery this payload is restored for, when it is.
	sessionID string
	// handOver is the evidence of the restore an owner approved that this
	// payload is restored by, where it is: what an identity whose keys were
	// handed to its owners is recorded with (foundingproof.HandOver).
	handOver *foundingproof.HandOver
	// notes are what a restore of this payload has to tell the person.
	notes []string
}

// rootSeed is the root seed this archive carries, or nil.
func (p *RestoredPayload) rootSeed() []byte {
	if p == nil || p.Bundle == nil {
		return nil
	}
	if raw := p.Bundle.Sections["root_seed"]; len(raw) >= 32 {
		return raw
	}
	return nil
}

// TheWordsReproduceItsRootSeed reports whether the root seed this archive
// carries is the one the recovery words that opened it produce, as it is for a
// person's own identity. A machine with owners carries a seed of its own.
func (p *RestoredPayload) TheWordsReproduceItsRootSeed() bool {
	root := p.rootSeed()
	return root != nil && len(p.wordsSeed) > 0 && subtle.ConstantTimeCompare(root, p.wordsSeed) == 1
}

// PairwiseRoot is the seed this identity's pairwise contact keys were derived
// from: its root seed, which the archive carries. An archive without one is
// checked against the words' seed, which is the root seed of a person's own
// identity.
func (p *RestoredPayload) PairwiseRoot() []byte {
	if root := p.rootSeed(); root != nil {
		return root
	}
	return p.wordsSeed
}

// ContactPairwiseExpectation extends contact records with HD pairwise expectations.
type ContactPairwiseExpectation struct {
	store.ContactRecord
	PairwisePublicKey string `json:"pairwise_public_key,omitempty"`
}

// ErrIncrementalBackup refuses an archive that holds only what changed since
// the last one. Restoring it alone would quietly leave out everything that did
// not change.
var ErrIncrementalBackup = errors.New(
	"this archive is an incremental backup and cannot be restored on its own")

// RestoreFromArchive opens a .iab with the recovery words, and parses its
// identity and contacts.
//
// Who made it is checked before anything in it is believed
// (backup.OpenSigned): the archive carries its identity's signature, made at
// the last event of the key log it carries, and that log verifies as the
// identity's from its founding. Opening an archive proves only that it was
// encrypted to this person, because sealing needs only a public key; a restore
// then writes what the archive carries into an Identity Agent, so an archive
// somebody else made is their content in somebody's Identity Agent. Nothing in
// the request can pass this over: an archive that is not signed is refused.
// What cuts a file short or changes it is refused before the words are tried.
func RestoreFromArchive(data []byte, req OpenRequest) (*RestoredPayload, error) {
	opened, err := backup.OpenSigned(data, backup.OpenRequest{
		Mnemonic:   req.Mnemonic,
		Passphrase: req.Passphrase,
		BIP39Seed:  req.BIP39Seed,
		Shares:     req.Shares,
	})
	if err != nil {
		// Needing shares is not this archive failing to open, and wrapping it
		// as one produced "archive open failed: the recovery words are right"
		// — a sentence that contradicts itself, on the screen of somebody in
		// the middle of losing their identity. It travels untouched so the
		// layers above can act on it. So does a refusal that is about the
		// file, whatever words are given.
		var needs *backup.ErrNeedsShares
		if errors.As(err, &needs) || backup.IsAboutTheFile(err) {
			return nil, err
		}
		if errors.Is(err, backup.ErrNotARecoveryPhrase) {
			return nil, &ErrWordsDoNotOpen{Err: err}
		}
		return nil, fmt.Errorf("archive open failed: %w", err)
	}
	bundle, manifest := opened.Bundle, opened.Manifest

	// An archive that cannot restore on its own is refused, loudly.
	//
	// A delta carries only what changed since the last backup. Restoring one
	// alone gives an identity plus whatever happened to change recently, and
	// silently omits everything that did not — contacts, credentials, files —
	// which is indistinguishable from a complete restore from the outside.
	//
	// Refusing is the whole point. Somebody who is told their archive is a
	// partial one can go and find the full snapshot it extends. Somebody handed
	// a quietly incomplete restore finds out months later, if ever.
	if !manifest.SelfSufficient && manifest.SnapshotType == backup.SnapshotDelta {
		return nil, fmt.Errorf("%w: it holds only what changed, taken %s. "+
			"Restore the most recent FULL backup instead",
			ErrIncrementalBackup, manifest.CreatedAt)
	}

	out := &RestoredPayload{
		Manifest: *manifest,
		Bundle:   bundle,
		signedBy: opened.SignedBy,
		wasSplit: len(req.Shares) > 0,
	}
	if req.Mnemonic != "" || len(req.BIP39Seed) > 0 {
		if out.wordsSeed, err = BIP39Seed(req); err != nil {
			return nil, err
		}
		out.openedWithTwentyFourWords = len(req.BIP39Seed) == 0
		out.wordsSealKey, out.wordsSealOwnerBytes, out.wordsOpenASealedSlot = backup.SealedSlotKeyFrom(*manifest, out.wordsSeed)
	}

	if err := out.readSections(); err != nil {
		return nil, err
	}
	// The identity the archive says it restores is the one whose key log
	// signed it.
	if out.Identity == nil || out.Identity.AID != manifest.IdentityAID {
		return nil, fmt.Errorf("%w: its header names %s, and that is not the identity it restores",
			backup.ErrNotThisIdentity, manifest.IdentityAID)
	}
	return out, nil
}

// readSections reads the identity, its key log and its contacts from the
// payload's sections.
func (out *RestoredPayload) readSections() error {
	bundle := out.Bundle
	if raw, ok := bundle.Sections["identity_state"]; ok && len(raw) > 0 {
		var id store.IdentityState
		if err := json.Unmarshal(raw, &id); err != nil {
			return fmt.Errorf("identity_state parse: %w", err)
		}
		out.Identity = &id
	}

	if raw, ok := bundle.Sections["kel_events"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.KelEvents); err != nil {
			return fmt.Errorf("kel_events parse: %w", err)
		}
	}

	if raw, ok := bundle.Sections["contacts"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.Contacts); err != nil {
			return fmt.Errorf("contacts parse: %w", err)
		}
	}
	// The bytes a contact's key is made from travel beside the contacts, never
	// in a contact's JSON form (backup.ContactKeysSection).
	if raw, ok := bundle.Sections[backup.ContactKeysSection]; ok && len(raw) > 0 {
		var keys []backup.ContactKey
		if err := json.Unmarshal(raw, &keys); err != nil {
			return fmt.Errorf("contact keys parse: %w", err)
		}
		byAID := map[string]backup.ContactKey{}
		for _, k := range keys {
			byAID[k.AID] = k
		}
		for i := range out.Contacts {
			if k, ok := byAID[out.Contacts[i].AID]; ok && k.KeyScheme == 1 {
				out.Contacts[i].KeyScheme, out.Contacts[i].KeyBytes = 1, k.KeyBytes
			}
		}
	}
	return nil
}

// BIP39Seed resolves the BIP39 seed bytes from an open request.
func BIP39Seed(req OpenRequest) ([]byte, error) {
	if len(req.BIP39Seed) > 0 {
		return req.BIP39Seed, nil
	}
	if req.Mnemonic == "" {
		return nil, fmt.Errorf("mnemonic or bip39 seed required")
	}
	return backup.MnemonicToBIP39Seed(req.Mnemonic, "")
}
