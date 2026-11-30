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
	"identity-agent-core/secureenclave"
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

// pairwiseSigningSeed re-derives the private half of one of this device's
// pairwise identities, such as an owner identity, from the index it was
// minted at.
//
// Held nowhere: the seed is derived when it is needed and goes out of scope
// with the request. The index is the only thing written down, which is why
// losing it means never being able to sign to that machine again.
func (s *CoreServer) pairwiseSigningSeed(idx int) ([]byte, error) {
	rootSeed, err := ensureRootSeed(s.DataDir)
	if err != nil {
		return nil, err
	}
	return backup.DerivePairwiseSeed(rootSeed, idx, 0)
}

// pairwisePublicKey is the verification key for one of this device's pairwise
// identities, re-derived from the root seed and the index it was minted at,
// rather than stored as a second copy of the same fact.
func (s *CoreServer) pairwisePublicKey(idx int) (string, error) {
	seed, err := s.pairwiseSigningSeed(idx)
	if err != nil {
		return "", fmt.Errorf("derive the key at index %d: %w", idx, err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return iacrypto.VerkeyQB64(pub), nil
}
