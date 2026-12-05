package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"identity-agent-core/backup"
	"identity-agent-core/didcomm"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/keyderivation"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// What the owner's device sends to a machine it founds, and the helpers both
// sides of a founding share. The owner's device's steps are
// an_owners_device_founds_a_machine_by_anchoring_it.go; the machine's are
// a_machine_founds_by_prepare_and_commit.go.

// boxExpectOwner tells a machine which identity may claim it, and returns the
// status the machine answered. 409 means it was already told, by whoever set
// it up: the normal case for a machine somebody else set up, not a failure.
func boxExpectOwner(client *http.Client, base, code, claimer string) (int, error) {
	body, _ := json.Marshal(map[string]string{"claim_token": code, "owner_aid": claimer})
	resp, err := client.Post(base+"/api/provisioning/expect", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusConflict {
		return resp.StatusCode, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	return resp.StatusCode, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

// errMachineNeedsAnUpdate is an offer with no exchange: a machine that founds
// the way it did before prepare and commit, and must be updated first.
var errMachineNeedsAnUpdate = errors.New("the machine offers no founding exchange; it needs an update before it can be founded")

// boxPairingBegin asks a machine for its offer.
func boxPairingBegin(client *http.Client, base string) (*pairingBeginResponse, error) {
	resp, err := client.Post(base+"/api/pairing/begin", "application/json", strings.NewReader("{}"))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var offer pairingBeginResponse
	if err := boundedread.Decode(resp.Body, boundedread.Document, &offer); err != nil {
		return nil, err
	}
	if offer.PublicKey == "" || offer.ExchangeID == "" {
		return nil, errMachineNeedsAnUpdate
	}
	return &offer, nil
}

// didFromResult reads a DID out of a decoded JSON response.
//
// It arrives as a map rather than a typed value because the response is
// whatever the machine sent, so it round-trips through JSON to be read as the
// thing it claims to be. A machine that sent something else fails here, by
// name, rather than at the first attempt to encrypt to it.
func didFromResult(raw interface{}) (*didcomm.DID, error) {
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var did didcomm.DID
	if err := json.Unmarshal(encoded, &did); err != nil {
		return nil, fmt.Errorf("this is not a set of keys: %w", err)
	}
	if did.AID == "" {
		return nil, fmt.Errorf("the keys name no identity")
	}
	return &did, nil
}

// measurementOf reads what a machine was running out of the report it
// offered, or "" where it cannot be read.
func measurementOf(attestationB64 string) string {
	if attestationB64 == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(attestationB64)
	if err != nil {
		return ""
	}
	report, err := secureenclave.ParseSNPReport(raw)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(report.Measurement)
}

// ownerIdentitySigningSeed re-derives the seed of the key an owner identity
// this device minted signs with: for one made from drawn bytes (scheme 1), the
// key derivation contract's purpose 8 key from those bytes; for one made
// before, by the earlier tree at the index it was minted at. An owner identity
// signs with its founding key: its log is never rotated.
//
// Held nowhere: the seed is derived when it is needed and goes out of scope
// with the request. The bytes or the index are the only thing written down,
// which is why losing them means never being able to sign to that machine
// again.
func (s *CoreServer) ownerIdentitySigningSeed(owner store.MachineOwnerIdentity) ([]byte, error) {
	rootSeed, err := storedRootSeed(s.DataDir)
	if err != nil {
		return nil, err
	}
	defer clear(rootSeed)
	switch owner.KeyScheme {
	case 1:
		key, err := keyderivation.Ed25519Key(rootSeed, keyderivation.MachineOwner, 0, owner.KeyBytes, 0)
		if err != nil {
			return nil, fmt.Errorf("make the key of owner identity %s: %w", owner.AID, err)
		}
		defer clear(key)
		return append([]byte(nil), key.Seed()...), nil
	case 0:
		if owner.KeyIndex <= 0 {
			return nil, fmt.Errorf("owner identity %s is kept with neither bytes nor an index", owner.AID)
		}
		return backup.DerivePairwiseSeed(rootSeed, owner.KeyIndex, 0)
	}
	return nil, fmt.Errorf("owner identity %s is kept under key scheme %d, which this build does not know", owner.AID, owner.KeyScheme)
}

// ownerIdentityPublicKey is the verification key of an owner identity this
// device minted, re-derived rather than stored as a second copy of the fact.
func (s *CoreServer) ownerIdentityPublicKey(owner store.MachineOwnerIdentity) (string, error) {
	seed, err := s.ownerIdentitySigningSeed(owner)
	if err != nil {
		return "", err
	}
	defer clear(seed)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return iacrypto.VerkeyQB64(pub), nil
}
