package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"identity-agent-core/atomicfile"
	"identity-agent-core/relay"
)

// Remembering the identity this agent enrolled with a relay operator.
//
// A relay allocation is a durable address: the whole reason to prefer it over a
// tunnel is that it is provably this agent's and can be handed to a counterparty
// who has to find the agent again months later. That promise only holds if the
// SAME enrollment AID is presented on every start — the operator maps the AID to
// an allocation, so a fresh AID each start means a fresh allocation and a new
// public URL, silently breaking every address already handed out.
//
// The enrollment used to be minted fresh on every start and kept only in memory,
// so each restart re-enrolled and the relay's public URL changed — defeating the
// point of a relay. This records which enrollment was minted so the next start
// reuses it instead of minting another.
//
// It is a file next to the root seed rather than a row in the data store, for the
// same reason the pairing offer is: it is a fact this agent must know about
// itself early in startup, and it mirrors that established pattern exactly.
//
// The signing seed is deliberately NOT stored. It is re-derived from the root
// seed on demand — from the relay's address (or, for a relay not in its one
// form, from random bytes kept here), or for a record made before from its
// index — so the only secret on disk stays the root seed.

// Each mode has its own enrolment, and so its own record: a public address uses
// an enrolment identifier of its own, never the one private addresses use
// (ADR-048 §1).
const (
	relayEnrollmentFileName       = "relay-enrollment.json"
	publicRelayEnrollmentFileName = "relay-public-enrollment.json"
)

// storedRelayEnrollment is what has to survive a restart for a relay's public
// URL to stay stable across restarts.
//
// The OOBI is deliberately NOT stored. It is composed from the agent's current
// public URL, which legitimately changes, so storing it would pin the agent to
// wherever it was when it first enrolled — the same class of bug this whole
// record exists to prevent, one layer along. The AID is the durable fact; the
// address is looked up fresh.
type storedRelayEnrollment struct {
	// BaseURL is the operator this enrollment belongs to. A different operator is
	// a different enrollment, so an enrollment recorded for one operator is not
	// reused for another — that would present one operator's AID to another.
	BaseURL string `json:"base_url"`
	// AID is the pairwise enrollment identity. It is a digest of an inception
	// event, so it cannot be re-derived from the index alone and must be stored.
	AID string `json:"aid"`
	// Scheme says how the enrolment key is made (ADR-089 Amendment 1). 0 is
	// the earlier tree: the root seed at RelationshipIndex. 1 is the key
	// derivation contract, at Purpose: 4 (a relay enrolment, from Context and
	// Instance, which the words alone make again) or 1 (for a relay whose
	// address is not in its one form, such as http in development, from the
	// 32 random bytes in KeyBytesB64). Written always, so a record says which
	// it is; a record of scheme 0 with no index is damaged, never read at 0.
	Scheme int `json:"scheme"`
	// RelationshipIndex is the HD index a scheme 0 enrollment seed derives
	// from. The seed itself is never stored.
	RelationshipIndex int `json:"relationship_index"`
	// Purpose, Context and Instance are a scheme 1 enrolment's: the context
	// is "private:" or "public:" and the relay's address in its one form, as
	// the bytes the key was made from.
	Purpose  int    `json:"purpose,omitempty"`
	Context  string `json:"context,omitempty"`
	Instance uint32 `json:"instance"`
	// KeyBytesB64 is the 32 random bytes of an enrolment made at purpose 1.
	KeyBytesB64 string `json:"key_bytes_b64,omitempty"`
	// PublicKey is the base64url Ed25519 verification key, which is what
	// /public/{aid}/did.json serves.
	PublicKey string `json:"public_key"`
	// KEL is the key event log, which is what /public/oobi/{aid} serves. Without
	// it the AID is remembered but cannot be resolved, which to the operator is
	// indistinguishable from it being gone.
	KEL []map[string]interface{} `json:"kel"`
	// Allocations are the addresses the relay granted, held again on every
	// start so they do not change. A private address carries the secret that
	// holds it, which the relay stores only a commitment to; this file is
	// written owner-only for that reason.
	Allocations []relay.Allocation `json:"allocations,omitempty"`
	// PendingDomains are custom domains asked for at a public relay and
	// waiting for their DNS proof.
	PendingDomains []relay.DomainProof `json:"pending_domains,omitempty"`
}

func relayEnrollmentPath(dataDir, fileName string) string {
	return filepath.Join(dataDir, fileName)
}

// saveRelayEnrollment records the enrollment this agent has just minted.
//
// Written with the same atomic write-flush-rename-flush dance as the pairing
// offer, and for the same reason: this record is written by an agent that is
// often killed rather than shut down, and a write-and-rename that never reaches
// the disk leaves a restart re-enrolling and the public URL moving — the exact
// failure this closes.
func saveRelayEnrollment(dataDir, fileName string, enr storedRelayEnrollment) error {
	if dataDir == "" {
		return fmt.Errorf("no data directory, so the relay enrollment cannot be remembered")
	}
	if enr.AID == "" {
		return fmt.Errorf("refusing to record a relay enrollment with no AID")
	}
	if enr.BaseURL == "" {
		return fmt.Errorf("refusing to record a relay enrollment with no operator")
	}
	raw, err := json.MarshalIndent(enr, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := atomicfile.Write(relayEnrollmentPath(dataDir, fileName), raw, 0o600); err != nil {
		return fmt.Errorf("the relay enrollment could not be written durably, so it would not survive this agent stopping: %w", err)
	}
	return nil
}

// loadRelayEnrollment reads back the enrollment this agent minted, if any.
//
// A missing file is not an error: an agent that has never enrolled with a relay
// is the ordinary case.
func loadRelayEnrollment(dataDir, fileName string) (*storedRelayEnrollment, bool, error) {
	if dataDir == "" {
		return nil, false, nil
	}
	raw, err := os.ReadFile(relayEnrollmentPath(dataDir, fileName))
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var enr storedRelayEnrollment
	if err := json.Unmarshal(raw, &enr); err != nil {
		return nil, false, fmt.Errorf(
			"the recorded relay enrollment is unreadable, so this agent cannot tell which enrollment it presented: %w", err)
	}
	if enr.AID == "" {
		return nil, false, fmt.Errorf("the recorded relay enrollment has no AID")
	}
	return &enr, true, nil
}
