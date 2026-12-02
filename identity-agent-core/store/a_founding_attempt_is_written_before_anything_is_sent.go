package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// What an owner's device keeps of a founding it is making (ADR-087 decision
// 7). The attempt is written before anything is sent to the machine, and each
// step is written before it is taken, so a device that stops anywhere resumes
// from what it wrote rather than from what it remembers.

// The states of an attempt. Founded, Refused, Expired and Abandoned are
// final; every other state is resumed from.
const (
	AttemptStarted     = "started"      // written, nothing sent
	AttemptOffered     = "offered"      // the machine's offer is kept and was checked
	AttemptPrepareSent = "prepare_sent" // the signed request to prepare is kept and was sent
	AttemptChecked     = "checked"      // the prepared event is kept and passed the device's check
	AttemptAnchored    = "anchored"     // the owner identity's log anchors the checked event
	AttemptCommitSent  = "commit_sent"  // the commit was sent; its answer is not yet heard
	AttemptCommitted   = "committed"    // the machine says it committed the checked event
	AttemptFounded     = "founded"      // the address proved it holds M's key and both logs check
	AttemptRefused     = "refused"      // a check failed before anything was anchored
	AttemptExpired     = "expired"      // the machine signed that the exchange expired
	AttemptAbandoned   = "abandoned"    // the person gave the attempt up
)

// AttemptIsFinal reports whether an attempt in state is no longer resumed.
func AttemptIsFinal(state string) bool {
	switch state {
	case AttemptFounded, AttemptRefused, AttemptExpired, AttemptAbandoned:
		return true
	}
	return false
}

// ErrNoSuchAttempt is an attempt identifier this device does not hold.
var ErrNoSuchAttempt = errors.New("this device holds no such founding attempt")

// FoundingAttempt is one attempt as an owner's device keeps it.
type FoundingAttempt struct {
	ID         string `json:"attempt_id"`
	ExchangeID string `json:"exchange_id,omitempty"`
	MachineURL string `json:"machine_url"`
	// ClaimerAID is the identity the machine was told to expect, and OwnerAID
	// the owner identity the founding names, which anchors it. They are the
	// same where no separate founding owner is named.
	ClaimerAID string `json:"claimer_aid,omitempty"`
	OwnerAID   string `json:"owner_aid,omitempty"`
	Kind       string `json:"kind,omitempty"`
	// Params are what the person asked for, as JSON, kept so a resume asks
	// for the same thing.
	Params string `json:"-"`
	// Offer is the machine's offer as received, as JSON.
	Offer string `json:"-"`
	// PrepareRequest is the signed request to prepare, as sent.
	PrepareRequest []byte `json:"-"`
	// CheckedEvent is the prepared event's exact bytes as the device checked
	// them, and CheckedSignature the machine's signature over them.
	CheckedEvent     []byte `json:"-"`
	CheckedSignature string `json:"-"`
	MachineAID       string `json:"machine_aid,omitempty"`
	AnchorSAID       string `json:"anchor_said,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
	// Standing is anchored or confirmed, once founded.
	Standing string `json:"standing,omitempty"`
	State    string `json:"state"`
	// Reason is what a resumable attempt waits for, or why a final one
	// ended, as a code a screen switches on; Error says it in words.
	Reason    string `json:"reason,omitempty"`
	Error     string `json:"error,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`

	// UncheckedMeasurement is the measurement a development build accepted
	// the machine at without its being on any list, in hex. It is kept
	// beside the offer, in the offer's JSON, and read back from there, so it
	// stays on every answer about the attempt. Never set in a production
	// build.
	UncheckedMeasurement string `json:"unchecked_measurement,omitempty"`
}

const attemptColumns = `attempt_id, exchange_id, machine_url, claimer_aid, owner_aid, kind, params, offer,
	prepare_request, checked_event, checked_signature, machine_aid, anchor_said, expires_at, standing, state,
	reason, error, created_at, updated_at`

func scanAttempt(r rowScanner) (*FoundingAttempt, error) {
	var a FoundingAttempt
	if err := r.Scan(&a.ID, &a.ExchangeID, &a.MachineURL, &a.ClaimerAID, &a.OwnerAID, &a.Kind, &a.Params,
		&a.Offer, &a.PrepareRequest, &a.CheckedEvent, &a.CheckedSignature, &a.MachineAID, &a.AnchorSAID,
		&a.ExpiresAt, &a.Standing, &a.State, &a.Reason, &a.Error, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	var kept struct {
		UncheckedMeasurement string `json:"unchecked_measurement"`
	}
	if json.Unmarshal([]byte(a.Offer), &kept) == nil {
		a.UncheckedMeasurement = kept.UncheckedMeasurement
	}
	return &a, nil
}

// SaveFoundingAttempt writes an attempt whole, on disk before it returns.
func (s *SQLiteStore) SaveFoundingAttempt(a FoundingAttempt) error {
	if a.ID == "" || a.MachineURL == "" || a.State == "" {
		return fmt.Errorf("an attempt needs its identifier, the machine's address and its state")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if a.CreatedAt == "" {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	return s.durablyLocking("founding_attempts", false, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO founding_attempts (`+attemptColumns+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(attempt_id) DO UPDATE SET exchange_id = excluded.exchange_id,
				machine_url = excluded.machine_url, claimer_aid = excluded.claimer_aid,
				owner_aid = excluded.owner_aid, kind = excluded.kind, params = excluded.params,
				offer = excluded.offer, prepare_request = excluded.prepare_request,
				checked_event = excluded.checked_event, checked_signature = excluded.checked_signature,
				machine_aid = excluded.machine_aid, anchor_said = excluded.anchor_said,
				expires_at = excluded.expires_at, standing = excluded.standing, state = excluded.state,
				reason = excluded.reason, error = excluded.error, updated_at = excluded.updated_at`,
			a.ID, a.ExchangeID, a.MachineURL, a.ClaimerAID, a.OwnerAID, a.Kind, a.Params, a.Offer,
			a.PrepareRequest, a.CheckedEvent, a.CheckedSignature, a.MachineAID, a.AnchorSAID, a.ExpiresAt,
			a.Standing, a.State, a.Reason, a.Error, a.CreatedAt, a.UpdatedAt)
		if err != nil {
			return fmt.Errorf("could not keep the founding attempt: %w", err)
		}
		return nil
	})
}

// FoundingAttempt returns the attempt with this identifier, or
// ErrNoSuchAttempt.
func (s *SQLiteStore) FoundingAttempt(id string) (*FoundingAttempt, error) {
	a, err := scanAttempt(s.db.QueryRow(`SELECT `+attemptColumns+` FROM founding_attempts WHERE attempt_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSuchAttempt
	}
	if err != nil {
		return nil, fmt.Errorf("could not read the founding attempt: %w", err)
	}
	return a, nil
}

// FoundingAttempts returns every attempt, the newest first.
func (s *SQLiteStore) FoundingAttempts() ([]FoundingAttempt, error) {
	rows, err := s.db.Query(`SELECT ` + attemptColumns + ` FROM founding_attempts ORDER BY created_at DESC, attempt_id`)
	if err != nil {
		return nil, fmt.Errorf("could not list the founding attempts: %w", err)
	}
	defer rows.Close()
	var out []FoundingAttempt
	for rows.Next() {
		a, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}
