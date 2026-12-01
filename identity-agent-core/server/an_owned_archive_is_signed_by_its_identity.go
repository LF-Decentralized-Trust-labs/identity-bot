package server

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// The Identity Agent's own identity signs the archives only its owners can
// open (backup.ArchiveSigner). It signs with the key it holds of the key state
// in force, where its log stands now, and finds the key state at any earlier
// place of its own log to check an archive made there.

type identityArchiveSigner struct{ s *CoreServer }

func (s *CoreServer) archiveSigner() backup.ArchiveSigner { return identityArchiveSigner{s} }

// Place is where the identity's own key log stands now.
func (a identityArchiveSigner) Place() (backup.KeyLogPlace, error) {
	events, err := a.ownEvents()
	if err != nil {
		return backup.KeyLogPlace{}, err
	}
	return keyLogPlaceAt(events, events[len(events)-1].SequenceNumber)
}

// KeysAt is the key state in force at sn (lowercase hex) of the identity's own
// key log.
func (a identityArchiveSigner) KeysAt(sn string) (backup.KeyLogPlace, error) {
	n, err := strconv.ParseInt(sn, 16, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 16) != sn {
		return backup.KeyLogPlace{}, fmt.Errorf("%q is not a sequence number in lowercase hex", sn)
	}
	events, err := a.ownEvents()
	if err != nil {
		return backup.KeyLogPlace{}, err
	}
	return keyLogPlaceAt(events, int(n))
}

// Sign signs text with the identity's key this Identity Agent holds, at its
// place in the key state, and answers backup.ErrCannotSignAsTheIdentity where
// it holds no key in that key state (its keys were handed to its owners).
func (a identityArchiveSigner) Sign(text []byte, place backup.KeyLogPlace) ([]string, error) {
	seed, err := a.s.identitySigningSeed()
	if errors.Is(err, errKeyElsewhere) {
		return nil, fmt.Errorf("%w: %v", backup.ErrCannotSignAsTheIdentity, err)
	}
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	defer clear(priv)
	own := iacrypto.VerkeyQB64(priv.Public().(ed25519.PublicKey))
	at := -1
	for i, k := range place.Keys {
		if k == own {
			at = i
			break
		}
	}
	if at < 0 {
		return nil, fmt.Errorf("%w: the key it holds is not in the key state in force", backup.ErrCannotSignAsTheIdentity)
	}
	if at != 0 {
		return nil, fmt.Errorf("%w: its key is at index %d of the key state, and an archive is signed at index 0", backup.ErrCannotSignAsTheIdentity, at)
	}
	// Its own key alone, whatever the threshold: see backup.ArchiveSigner. The
	// owners' keys, after an ownership ceremony, sign nothing here.
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(priv, text), keri.SamePlace(at))
	if err != nil {
		return nil, err
	}
	return []string{sig}, nil
}

func (a identityArchiveSigner) ownEvents() ([]store.EventRecord, error) {
	// No identity or no key log here is a machine that cannot sign as its
	// identity, and its archive is written as before; a store that cannot be
	// read is a fault, and the backup fails as it does on any other.
	id, err := a.s.DataStore.GetIdentity()
	if err != nil {
		return nil, fmt.Errorf("the identity cannot be read: %w", err)
	}
	if id == nil {
		return nil, fmt.Errorf("%w: this Identity Agent has no identity", backup.ErrCannotSignAsTheIdentity)
	}
	events, err := a.s.DataStore.GetEvents(id.AID)
	if err != nil {
		return nil, fmt.Errorf("the identity's key log cannot be read: %w", err)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("%w: the identity has no key log here", backup.ErrCannotSignAsTheIdentity)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].SequenceNumber < events[j].SequenceNumber })
	return events, nil
}

// keyLogPlaceAt is the place sn in a key log: the digest of the event there,
// and the keys and signing threshold of the last establishment event at or
// before it.
func keyLogPlaceAt(events []store.EventRecord, sn int) (backup.KeyLogPlace, error) {
	place := backup.KeyLogPlace{SN: strconv.FormatInt(int64(sn), 16)}
	found := false
	for _, rec := range events {
		if rec.SequenceNumber > sn {
			break
		}
		var ev struct {
			T  string          `json:"t"`
			D  string          `json:"d"`
			K  []string        `json:"k"`
			Kt json.RawMessage `json:"kt"`
		}
		if err := json.Unmarshal([]byte(rec.EventJSON), &ev); err != nil {
			return backup.KeyLogPlace{}, fmt.Errorf("event %d of the identity's key log cannot be read: %w", rec.SequenceNumber, err)
		}
		switch ev.T {
		case "icp", "rot", "dip", "drt":
			place.Keys, place.Threshold = ev.K, ev.Kt
		}
		if rec.SequenceNumber == sn {
			place.SAID, found = ev.D, true
		}
	}
	if !found || len(place.Keys) == 0 {
		return backup.KeyLogPlace{}, fmt.Errorf("the identity's key log holds no event at %s", place.SN)
	}
	return place, nil
}
