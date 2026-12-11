package backup

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// LogSigner is the ArchiveSigner of an Identity Agent that keeps its
// identity's key log in a store and holds the identity's own key: it signs
// with that key, at its place in the key state, and finds the key state at
// any place of its own log.
type LogSigner struct {
	Store store.Store
	// OwnKey answers the seed of the identity's Ed25519 key this Identity
	// Agent holds now, for the caller to wipe, or ErrCannotSignAsTheIdentity
	// where it holds none.
	OwnKey func() ([]byte, error)
	// Holds answers, without reading any secret, nil where this Identity
	// Agent holds its identity's own key and ErrCannotSignAsTheIdentity where
	// it is known not to. Nil is read as holding it.
	Holds func() error
}

// CanSign is whether this Identity Agent has an identity with a key log and
// is not known to hold none of its keys. It reads no secret.
func (a LogSigner) CanSign() error {
	if a.Store == nil || a.OwnKey == nil {
		return fmt.Errorf("%w: it was given nothing to sign with", ErrCannotSignAsTheIdentity)
	}
	if _, err := a.ownEvents(); err != nil {
		return err
	}
	if a.Holds != nil {
		return a.Holds()
	}
	return nil
}

// KeysAt is the key state in force at sn (lowercase hex) of the identity's own
// key log.
func (a LogSigner) KeysAt(sn string) (KeyLogPlace, error) {
	n, err := strconv.ParseInt(sn, 16, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 16) != sn {
		return KeyLogPlace{}, fmt.Errorf("%q is not a sequence number in lowercase hex", sn)
	}
	events, err := a.ownEvents()
	if err != nil {
		return KeyLogPlace{}, err
	}
	return keyLogPlaceAt(events, int(n))
}

// Sign signs text with the identity's key this Identity Agent holds, and
// answers ErrCannotSignAsTheIdentity where that key is not at index 0 of the
// key state at place.
func (a LogSigner) Sign(text []byte, place KeyLogPlace) ([]string, error) {
	if a.OwnKey == nil {
		return nil, fmt.Errorf("%w: it was given nothing to sign with", ErrCannotSignAsTheIdentity)
	}
	seed, err := a.OwnKey()
	if err != nil {
		return nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	wipe(seed)
	defer wipe(priv)
	own := iacrypto.VerkeyQB64(priv.Public().(ed25519.PublicKey))
	at := -1
	for i, k := range place.Keys {
		if k == own {
			at = i
			break
		}
	}
	if at < 0 {
		return nil, fmt.Errorf("%w: the key it holds is not in the key state in force", ErrCannotSignAsTheIdentity)
	}
	if at != 0 {
		return nil, fmt.Errorf("%w: its key is at index %d of the key state, and an archive is signed at index 0", ErrCannotSignAsTheIdentity, at)
	}
	// Its own key alone, whatever the threshold: see ArchiveSigner. The
	// owners' keys, after an ownership ceremony, sign nothing here.
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(priv, text), keri.SamePlace(at))
	if err != nil {
		return nil, err
	}
	return []string{sig}, nil
}

func (a LogSigner) ownEvents() ([]store.EventRecord, error) {
	// No identity or no key log here is an Identity Agent that cannot sign
	// as its identity; a store that cannot be read is a fault, and the backup
	// fails as it does on any other.
	if a.Store == nil {
		return nil, fmt.Errorf("%w: it has no store", ErrCannotSignAsTheIdentity)
	}
	id, err := a.Store.GetIdentity()
	if err != nil {
		return nil, fmt.Errorf("the identity cannot be read: %w", err)
	}
	if id == nil {
		return nil, fmt.Errorf("%w: this Identity Agent has no identity", ErrCannotSignAsTheIdentity)
	}
	events, err := a.Store.GetEvents(id.AID)
	if err != nil {
		return nil, fmt.Errorf("the identity's key log cannot be read: %w", err)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("%w: the identity has no key log here", ErrCannotSignAsTheIdentity)
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].SequenceNumber < events[j].SequenceNumber })
	return events, nil
}

// keyLogPlaceAt is the place sn in a key log: the digest of the event there,
// and the keys and signing threshold of the last establishment event at or
// before it.
func keyLogPlaceAt(events []store.EventRecord, sn int) (KeyLogPlace, error) {
	place := KeyLogPlace{SN: strconv.FormatInt(int64(sn), 16)}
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
			return KeyLogPlace{}, fmt.Errorf("event %d of the identity's key log cannot be read: %w", rec.SequenceNumber, err)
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
		return KeyLogPlace{}, fmt.Errorf("the identity's key log holds no event at %s", place.SN)
	}
	return place, nil
}

// canSignAsTheIdentity is whether this Identity Agent would sign an archive
// now, asked before anything is collected: nil, or ErrCannotSignAsTheIdentity
// with the reason.
func (s *Service) canSignAsTheIdentity() error {
	if s.ArchiveSigner == nil {
		return fmt.Errorf("%w: it was given nothing to sign with", ErrCannotSignAsTheIdentity)
	}
	return s.ArchiveSigner.CanSign()
}

// cannotSignAsTheIdentity is that this Identity Agent is known not to hold
// its identity's own key. A signer that could not be asked is not that.
func (s *Service) cannotSignAsTheIdentity() bool {
	return errors.Is(s.canSignAsTheIdentity(), ErrCannotSignAsTheIdentity)
}
