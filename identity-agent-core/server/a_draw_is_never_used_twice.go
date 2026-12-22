package server

// A key made from random bytes is made from bytes never drawn before
// (ADR-089 Amendment 1).
//
// Every key the key derivation contract makes from a draw (a contact and every
// other pairwise identifier, purpose 1; an asset's id, purpose 3; the
// witnessing key, purpose 5; the log signer, purpose 6; an owner identity,
// purpose 8) and the salt a machine is founded through take their bytes from
// drawForAKey. It records the draw's SHA-256 in the table of draws BEFORE
// anything is made from the bytes, so a repeat is found before a key exists,
// and the row that keeps the bytes is written before anything made from the
// key leaves this process.
//
// A repeat is drawn again at most twice and then refused, or refused outright
// where a second draw would hide a fault that matters more than the act
// (the witnessing key and the log signer). Either way the fault is logged
// where the owner can see it.

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"

	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/keyderivation"
	"identity-agent-core/store"
)

// keyDrawSource is where every draw a key is made from comes from. A test
// replaces it with a source that repeats, through the real routes; nothing
// outside a test assigns it (TestOnlyATestReplacesTheSourceOfDraws).
var keyDrawSource = settingOf[io.Reader](rand.Reader)

// The refusal codes of a draw.
const (
	codeRandomSourceRepeats = "random_source_repeats"
	codeNoRandomBytes       = "no_random_bytes"
)

// errDraw is a draw refused, with its code.
type errDraw struct {
	Code   string
	Detail string
}

func (e *errDraw) Error() string { return e.Code + ": " + e.Detail }

// errRandomSourceRepeats is matched by errors.Is for any draw refused as a repeat.
var errRandomSourceRepeats = &errDraw{Code: codeRandomSourceRepeats}

func (e *errDraw) Is(target error) bool {
	t, ok := target.(*errDraw)
	return ok && t.Code == e.Code
}

// drawPurposeFoundingSalt is the purpose a machine's founding salt is recorded
// under in the table of draws. It is no purpose of the key derivation
// contract: the salt makes the machine's own keys on the earlier tree.
const drawPurposeFoundingSalt = 0

// redrawsAllowed is how many times a repeated draw is drawn again before the
// act is refused.
const redrawsAllowed = 2

// drawForAKey draws 32 bytes for a key of purpose p and records them. With
// redraw, a repeat is drawn again at most twice; without, it is refused at
// once. A source that gives no bytes refuses the act.
func (s *CoreServer) drawForAKey(p keyderivation.Purpose, redraw bool) ([]byte, error) {
	return s.drawBytes(int(p), store.DrawnSize, redraw)
}

// drawBytes is drawForAKey for a draw of any length under a numbered purpose:
// the founding salt and an asset's 16-byte id are recorded the same way.
func (s *CoreServer) drawBytes(purpose, n int, redraw bool) ([]byte, error) {
	if s.DataStore == nil {
		return nil, fmt.Errorf("no store to record the draw in")
	}
	tries := 1
	if redraw {
		tries += redrawsAllowed
	}
	for i := 0; i < tries; i++ {
		b := make([]byte, n)
		if _, err := io.ReadFull(keyDrawSource.get(), b); err != nil {
			return nil, &errDraw{Code: codeNoRandomBytes, Detail: "the operating system gave no random bytes, " +
				"so no key was made: " + err.Error()}
		}
		err := s.DataStore.RecordDraw(purpose, b)
		if err == nil {
			if i > 0 {
				log.Printf("[draw] FAULT: the random source gave bytes it had given before, for a key of purpose %d; "+
					"they were drawn again and the new bytes used. A source that repeats is a fault of this device", purpose)
			}
			return b, nil
		}
		if !errors.Is(err, store.ErrDrawRepeated) {
			return nil, err
		}
	}
	log.Printf("[draw] FAULT: the random source repeated %d times for a key of purpose %d; nothing was made", tries, purpose)
	return nil, &errDraw{Code: codeRandomSourceRepeats, Detail: "the random source gave bytes it had given " +
		"before, so no key was made from them"}
}

// contractFounding is what a founding event of an identifier made by the key
// derivation contract commits to: the Ed25519 key of generation 0 in force,
// and as its next keys the Ed25519 key of generation 1 and the ML-DSA-65 key
// of generation 1, with a next threshold of one, as every such founding does
// (ADR-089 Amendment 1).
type contractFounding struct {
	Key           ed25519.PrivateKey
	PublicKey     string // qb64
	NextPublicKey string // qb64, Ed25519 generation 1
	NextDigests   []string
}

func contractKeysOf(root []byte, p keyderivation.Purpose, instance uint32, context []byte) (contractFounding, error) {
	key0, err := keyderivation.Ed25519Key(root, p, instance, context, 0)
	if err != nil {
		return contractFounding{}, err
	}
	key1, err := keyderivation.Ed25519Key(root, p, instance, context, 1)
	if err != nil {
		return contractFounding{}, err
	}
	pq1, err := keyderivation.DerivePostQuantumKey(root, p, instance, context, 1)
	if err != nil {
		return contractFounding{}, err
	}
	next := iacrypto.VerkeyQB64(key1.Public().(ed25519.PublicKey))
	classical, err := iacrypto.NextKeyDigest(next)
	if err != nil {
		return contractFounding{}, err
	}
	return contractFounding{
		Key:           key0,
		PublicKey:     iacrypto.VerkeyQB64(key0.Public().(ed25519.PublicKey)),
		NextPublicKey: next,
		NextDigests:   []string{classical, pq1.Digest},
	}, nil
}

// refuseIfADrawIsRefused writes a refused draw, or an owner identity refused
// for want of a witness, with its code, and reports whether it did.
func refuseIfADrawIsRefused(w http.ResponseWriter, err error) bool {
	var d *errDraw
	if errors.As(err, &d) {
		jsonreply.Write(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "No key was made", Details: d.Error(), Code: d.Code})
		return true
	}
	if errors.Is(err, errNoWitnessForThisIdentifier) {
		jsonreply.Write(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "No owner identity was given", Details: err.Error(), Code: codeOwnerIdentityNeedsAWitness})
		return true
	}
	return false
}

// codeOwnerIdentityNeedsAWitness is the code of an owner identity refused
// because no witness could be named or none receipted its founding.
const codeOwnerIdentityNeedsAWitness = "owner_identity_needs_a_witness"
