package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"identity-agent-core/foundingproof"
)

// What a machine keeps of a founding, from its offer until it ends (ADR-087
// decision 7 and Amendment 1, ADR-034 Amendment 1).
//
// An exchange is one attempt to found. It is written at its offer, written
// again with everything the request to prepare carried before the machine
// answers it, and kept until it is committed or ends by expiry or
// cancellation. A machine holds one exchange at a time: the unique live
// column is that rule.
//
// When an exchange ends, everything but its identifier, its state and its
// derivation index is erased in one transaction with secure_delete on, and the
// write-ahead log is then checkpointed and truncated, so the store's own files
// keep no copy of the founding salt or the prepared event. After commit only
// the identifier and the state stay; the salt has moved to the identity.

// The kinds of an exchange (ADR-034 Amendment 3). A machine holds one
// exchange at a time, of any kind.
const (
	ExchangeKindFounding        = "founding"
	ExchangeKindRestoreIdentity = "restore_identity"
	ExchangeKindBackupCheck     = "backup_check"
)

// ErrAnotherKindOfExchange is an exchange asked for while one of another kind
// is under way.
var ErrAnotherKindOfExchange = errors.New("this machine holds an exchange of another kind")

// The states of an exchange.
const (
	ExchangeOffered    = "offered"
	ExchangePrepared   = "prepared"
	ExchangeCommitting = "committing"
	ExchangeCommitted  = "committed"
	ExchangeExpired    = "expired"
)

// ErrNoSuchExchange is an exchange identifier this machine does not hold.
var ErrNoSuchExchange = errors.New("this machine holds no such exchange")

// ErrExchangeMoved is a step asked of an exchange that is no longer in the
// state the step needs.
var ErrExchangeMoved = errors.New("the exchange is no longer in the state this step needs")

// ErrAlreadyHoldsAnIdentity is a commit on a machine that holds an identity
// other than the one the founding founds.
var ErrAlreadyHoldsAnIdentity = errors.New("this machine already holds another identity")

// ErrBeingFounded is an identity created, restored or replaced on a machine
// whose founding is under way, other than by the founding's own commit. The
// commit would otherwise overwrite it, or it the founding.
var ErrBeingFounded = errors.New("this machine is being founded, so no other identity is created or restored here until the founding ends")

// noIdentityWhileBeingFounded refuses to save an identity other than aid,
// the one already held, while an exchange is offered or prepared, and one
// other than the founding's own while it is being committed.
func noIdentityWhileBeingFounded(q sqlExecer, aid string) error {
	var held string
	if err := q.QueryRow(`SELECT aid FROM identity ORDER BY rowid LIMIT 1`).Scan(&held); err == nil && held == aid {
		return nil
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var state, machine string
	err := q.QueryRow(`SELECT state, machine_aid FROM founding_exchanges WHERE live = 1 AND kind = ?`,
		ExchangeKindFounding).Scan(&state, &machine)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	case state == ExchangeCommitting && machine == aid:
		return nil
	}
	return ErrBeingFounded
}

// FoundingExchange is one exchange as a machine keeps it.
type FoundingExchange struct {
	ID string
	// Kind is ExchangeKindFounding, or a kind of restore.
	Kind            string
	State           string
	DerivationIndex int
	Salt            []byte
	Challenge       string
	// Offer is the offer as the machine made it, as JSON.
	Offer string
	// Expected is the claim the machine was told to expect, as JSON.
	Expected string
	// Request is the request to prepare exactly as received.
	Request          []byte
	SignedText       string
	ClaimerSignature string
	FounderSignature string
	// ClaimerKEL and FounderKEL are the key logs the request carried, as
	// verified, as JSON.
	ClaimerKEL string
	FounderKEL string
	// PreparedEvent is the prepared inception's exact bytes, and
	// PreparedSignature the machine's signature over them.
	PreparedEvent     []byte
	PreparedSignature string
	MachineAID        string
	// OwnerKEL is the owner log a commit presented, kept while the commit is
	// finished.
	OwnerKEL   string
	PreparedAt string
	ExpiresAt  string
	EndedAt    string
	// Refusal is the stable code an exchange that ended refused ended with.
	Refusal string
	// StatusKey is, for a restore, the seed of the Ed25519 key its offer was
	// attested with, which signs every answer about it.
	StatusKey []byte
}

// RestoreApproval is what an owner's device keeps of a restore it approved a
// machine to make: public values only, enough to ask the machine what became
// of it and to record where the identity then runs.
type RestoreApproval struct {
	// MachineURL is where the machine's restore routes are reached: its
	// origin, then the path it is served under, if any. Kept in the column
	// named origin, which held only an origin before paths were allowed.
	ExchangeID, IdentityAID, OwnerAID, MachineURL, BackupSigningKey string
	ArchiveMadeAt, Measurement, ApprovedAt                          string
	Development                                                     bool
}

// KeepRestoreApproval keeps what a device approved; the same exchange again
// replaces it.
func (s *SQLiteStore) KeepRestoreApproval(a RestoreApproval) error {
	dev := 0
	if a.Development {
		dev = 1
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO restore_approvals (exchange_id, identity_aid, owner_aid, origin,
		backup_signing_key, archive_made_at, measurement, development, approved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ExchangeID, a.IdentityAID, a.OwnerAID, a.MachineURL, a.BackupSigningKey, a.ArchiveMadeAt, a.Measurement, dev, a.ApprovedAt)
	if err != nil {
		return fmt.Errorf("could not keep what was approved: %w", err)
	}
	return nil
}

// RestoreApprovalOf is what this device approved for an exchange, or
// ErrNoSuchExchange.
func (s *SQLiteStore) RestoreApprovalOf(id string) (*RestoreApproval, error) {
	var a RestoreApproval
	var dev int
	err := s.db.QueryRow(`SELECT exchange_id, identity_aid, owner_aid, origin, backup_signing_key, archive_made_at,
		measurement, development, approved_at FROM restore_approvals WHERE exchange_id = ?`, id).Scan(&a.ExchangeID,
		&a.IdentityAID, &a.OwnerAID, &a.MachineURL, &a.BackupSigningKey, &a.ArchiveMadeAt, &a.Measurement, &dev, &a.ApprovedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSuchExchange
	}
	if err != nil {
		return nil, fmt.Errorf("could not read what was approved: %w", err)
	}
	a.Development = dev == 1
	return &a, nil
}

// ForgetRestoreApprovals forgets what was approved for an exchange, and every
// approval made before olderThan.
func (s *SQLiteStore) ForgetRestoreApprovals(id string, olderThan time.Time) error {
	_, err := s.db.Exec(`DELETE FROM restore_approvals WHERE exchange_id = ? OR approved_at < ?`,
		id, olderThan.UTC().Format(time.RFC3339))
	return err
}

// Live reports whether the exchange has not ended.
func (e FoundingExchange) Live() bool {
	return e.State == ExchangeOffered || e.State == ExchangePrepared || e.State == ExchangeCommitting
}

const exchangeColumns = `exchange_id, state, derivation_index, salt, challenge, offer, expected, request,
	signed_text, claimer_signature, founder_signature, claimer_kel, founder_kel, prepared_event,
	prepared_signature, machine_aid, owner_kel, prepared_at, expires_at, ended_at, kind, refusal, status_key`

func scanExchange(r rowScanner) (*FoundingExchange, error) {
	var e FoundingExchange
	if err := r.Scan(&e.ID, &e.State, &e.DerivationIndex, &e.Salt, &e.Challenge, &e.Offer, &e.Expected,
		&e.Request, &e.SignedText, &e.ClaimerSignature, &e.FounderSignature, &e.ClaimerKEL, &e.FounderKEL,
		&e.PreparedEvent, &e.PreparedSignature, &e.MachineAID, &e.OwnerKEL, &e.PreparedAt, &e.ExpiresAt,
		&e.EndedAt, &e.Kind, &e.Refusal, &e.StatusKey); err != nil {
		return nil, err
	}
	return &e, nil
}

func foundingExchange(q interface {
	QueryRow(string, ...any) *sql.Row
}, where string, args ...any) (*FoundingExchange, error) {
	e, err := scanExchange(q.QueryRow(`SELECT `+exchangeColumns+` FROM founding_exchanges WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoSuchExchange
	}
	if err != nil {
		return nil, fmt.Errorf("could not read the founding exchange: %w", err)
	}
	return e, nil
}

// FoundingExchange returns the exchange with this identifier, or
// ErrNoSuchExchange.
func (s *SQLiteStore) FoundingExchange(id string) (*FoundingExchange, error) {
	return foundingExchange(s.db, `exchange_id = ?`, id)
}

// LiveFoundingExchange returns the founding that has not ended, or
// ErrNoSuchExchange where there is none, which is also the answer while an
// exchange of another kind is under way (LiveExchange).
func (s *SQLiteStore) LiveFoundingExchange() (*FoundingExchange, error) {
	return foundingExchange(s.db, `live = 1 AND kind = ?`, ExchangeKindFounding)
}

// LiveExchange returns the exchange of any kind that has not ended, or
// ErrNoSuchExchange where there is none.
func (s *SQLiteStore) LiveExchange() (*FoundingExchange, error) {
	return foundingExchange(s.db, `live = 1`)
}

// OfferFoundingExchange writes an offered exchange, unless one has not
// ended: then it returns that one and false, so the offer asked for again is
// the same offer.
func (s *SQLiteStore) OfferFoundingExchange(e FoundingExchange) (*FoundingExchange, bool, error) {
	if e.ID == "" || len(e.Salt) == 0 || e.DerivationIndex <= 0 {
		return nil, false, fmt.Errorf("an offered exchange needs its identifier, its salt and its derivation index")
	}
	var kept *FoundingExchange
	created := false
	err := s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		live, err := foundingExchange(tx, `live = 1`)
		if err == nil && live.Kind != ExchangeKindFounding {
			return ErrAnotherKindOfExchange
		}
		if err == nil {
			kept = live
			return nil
		}
		if !errors.Is(err, ErrNoSuchExchange) {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO founding_exchanges
			(exchange_id, state, live, derivation_index, salt, challenge, offer)
			VALUES (?, ?, 1, ?, ?, ?, ?)`, e.ID, ExchangeOffered, e.DerivationIndex, e.Salt, e.Challenge, e.Offer); err != nil {
			return fmt.Errorf("could not keep the offered exchange: %w", err)
		}
		e.State = ExchangeOffered
		kept, created = &e, true
		return nil
	})
	return kept, created, err
}

// PrepareFoundingExchange writes everything a prepare carried, and the
// prepared event, to an exchange still offered. It is on disk when this
// returns nil, before the machine answers.
func (s *SQLiteStore) PrepareFoundingExchange(e FoundingExchange) error {
	return s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE founding_exchanges SET state = ?, expected = ?, request = ?, signed_text = ?,
			claimer_signature = ?, founder_signature = ?, claimer_kel = ?, founder_kel = ?, prepared_event = ?,
			prepared_signature = ?, machine_aid = ?, prepared_at = ?, expires_at = ?
			WHERE exchange_id = ? AND state = ?`,
			ExchangePrepared, e.Expected, e.Request, e.SignedText, e.ClaimerSignature, e.FounderSignature,
			e.ClaimerKEL, e.FounderKEL, e.PreparedEvent, e.PreparedSignature, e.MachineAID, e.PreparedAt,
			e.ExpiresAt, e.ID, ExchangeOffered)
		if err != nil {
			return fmt.Errorf("could not keep the prepared exchange: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrExchangeMoved
		}
		return nil
	})
}

// CommitFoundingExchange keeps, in one transaction, the founding's event, the
// founded identity's state, and the exchange moved from prepared to
// committing with the owner log the commit presented. From here the founding
// stands; what is left of the commit is finished from this record, after a
// restart too, and then FinishFoundingExchange erases it.
//
// The founded identity's record is its first, so it is written behind proof
// that this machine's root seed makes the founding's key
// (RecordFirstIdentity). A commit asked again finds the record there and
// leaves it.
func (s *SQLiteStore) CommitFoundingExchange(id string, event EventRecord, identity IdentityState, ownerKEL string, proof foundingproof.Proof) error {
	return s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE founding_exchanges SET state = ?, owner_kel = ? WHERE exchange_id = ? AND state = ?`,
			ExchangeCommitting, ownerKEL, id, ExchangePrepared)
		if err != nil {
			return fmt.Errorf("could not mark the exchange committed: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrExchangeMoved
		}
		var held string
		if err := tx.QueryRow(`SELECT aid FROM identity ORDER BY rowid LIMIT 1`).Scan(&held); err == nil && held != identity.AID {
			return fmt.Errorf("%w: it holds %s", ErrAlreadyHoldsAnIdentity, held)
		}
		if err := s.saveEvent(tx, event); err != nil {
			return fmt.Errorf("could not keep the founding: %w", err)
		}
		if held == identity.AID {
			return updateIdentity(tx, identity)
		}
		return recordFirstIdentity(tx, identity, proof)
	})
}

// FinishFoundingExchange ends a committing exchange as committed, keeping
// only its identifier and its state.
func (s *SQLiteStore) FinishFoundingExchange(id string) error {
	return s.endExchange(id, []string{ExchangeCommitting}, ExchangeCommitted, false)
}

// EndFoundingExchange ends an exchange still offered or prepared as expired,
// which a cancellation is too, keeping only its identifier, its state and its
// derivation index. It returns the exchange as it stands afterwards: an
// exchange already committing or committed is left as it is, and one already
// expired is returned as expired.
func (s *SQLiteStore) EndFoundingExchange(id string) (*FoundingExchange, error) {
	err := s.endExchange(id, []string{ExchangeOffered, ExchangePrepared}, ExchangeExpired, true)
	if err != nil && !errors.Is(err, ErrExchangeMoved) {
		return nil, err
	}
	return s.FoundingExchange(id)
}

// endExchange replaces an exchange in one of the states from by a row that
// holds only what an ended exchange keeps, in a transaction that overwrites
// what it deletes, and then checkpoints and truncates the write-ahead log.
func (s *SQLiteStore) endExchange(id string, from []string, to string, keepIndex bool) error {
	return s.endExchangeWith(id, from, to, keepIndex, "")
}

func (s *SQLiteStore) endExchangeWith(id string, from []string, to string, keepIndex bool, refusal string) error {
	err := s.durablyLocking("founding_exchanges", true, func(tx *sql.Tx) error {
		e, err := foundingExchange(tx, `exchange_id = ?`, id)
		if err != nil {
			return err
		}
		allowed := false
		for _, st := range from {
			allowed = allowed || e.State == st
		}
		if !allowed {
			return ErrExchangeMoved
		}
		// Deleted and written again rather than updated, so every column that
		// held a secret is freed and overwritten, not rewritten in place.
		if _, err := tx.Exec(`DELETE FROM founding_exchanges WHERE exchange_id = ?`, id); err != nil {
			return fmt.Errorf("could not erase the exchange: %w", err)
		}
		index := 0
		if keepIndex {
			index = e.DerivationIndex
		}
		// A restore keeps the identity it was for, which is public, so its
		// status can still name it; a founding keeps nothing more than before.
		// A restore that went live also keeps the key its answers are signed
		// with, the offer's own: the identity's restored seed has replaced the
		// one it derives from. Every other restore erases it, since the seed
		// it derives from is still the machine's.
		machine := ""
		var statusKey []byte
		if e.Kind != ExchangeKindFounding {
			machine = e.MachineAID
		}
		if e.Kind == ExchangeKindRestoreIdentity && to == "live" {
			statusKey = e.StatusKey
		}
		if _, err := tx.Exec(`INSERT INTO founding_exchanges (exchange_id, state, derivation_index, ended_at, kind, machine_aid, refusal, status_key)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, to, index, time.Now().UTC().Format(time.RFC3339), e.Kind, machine, refusal, statusKey); err != nil {
			return fmt.Errorf("could not keep what an ended exchange keeps: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.truncateTheWriteAheadLog()
	return nil
}

// truncateTheWriteAheadLog copies the write-ahead log into the store's file
// and truncates it to nothing, so the frames that held erased content are not
// left in it. A reader holding the log open can make one pass fall short, so
// it is tried a few times; content still in the log after that goes at the
// next checkpoint, and is said here.
func (s *SQLiteStore) truncateTheWriteAheadLog() {
	for try := 0; try < 10; try++ {
		var busy, frames, moved int
		err := s.db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &moved)
		if err == nil && busy == 0 {
			return
		}
		time.Sleep(time.Duration(try+1) * 20 * time.Millisecond)
	}
	log.Printf("[store] the write-ahead log could not be truncated after an exchange ended; " +
		"what it held is overwritten at its next checkpoint")
}

// KeepFoundingOwnerLog keeps the owner log a machine verified when it
// founded, to serve beside its own (ADR-087 decision 4). A later copy of the
// same owner's log replaces it.
func (s *SQLiteStore) KeepFoundingOwnerLog(owner, machine, kel string) error {
	_, err := s.db.Exec(`INSERT INTO founding_owner_logs (owner_aid, machine_aid, kel, kept_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(owner_aid) DO UPDATE SET machine_aid = excluded.machine_aid, kel = excluded.kel, kept_at = excluded.kept_at`,
		owner, machine, kel, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("could not keep the owner log: %w", err)
	}
	return nil
}

// FoundingOwnerLogs returns every owner log kept at founding, by owner.
func (s *SQLiteStore) FoundingOwnerLogs() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT owner_aid, kel FROM founding_owner_logs ORDER BY owner_aid`)
	if err != nil {
		return nil, fmt.Errorf("could not read the owner logs: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var owner, kel string
		if err := rows.Scan(&owner, &kel); err != nil {
			return nil, err
		}
		out[owner] = kel
	}
	return out, rows.Err()
}

// ErrExchangeLive is an exchange begun while another has not ended.
var ErrExchangeLive = errors.New("this machine holds an exchange that has not ended")

// ErrHoldsAnIdentity is a restore begun on a machine that holds an identity.
var ErrHoldsAnIdentity = errors.New("this machine holds an identity")

// OfferRestoreExchange keeps a restore exchange as offered, unless any
// exchange has not ended or the machine holds an identity, both asked in the
// transaction that keeps it. A restore keeps its kind, the identity it is for
// (MachineAID), when its offer expires and its offer's public parts; its
// restore key and any content key are never kept.
func (s *SQLiteStore) OfferRestoreExchange(e FoundingExchange) error {
	if e.ID == "" || (e.Kind != ExchangeKindRestoreIdentity && e.Kind != ExchangeKindBackupCheck) {
		return fmt.Errorf("a restore exchange needs its identifier and its kind")
	}
	return s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		if _, err := foundingExchange(tx, `live = 1`); err == nil {
			return ErrExchangeLive
		} else if !errors.Is(err, ErrNoSuchExchange) {
			return err
		}
		if held, err := heldIdentifier(tx); err != nil {
			return err
		} else if held != "" {
			return ErrHoldsAnIdentity
		}
		if _, err := tx.Exec(`INSERT INTO founding_exchanges
			(exchange_id, state, live, derivation_index, offer, machine_aid, expires_at, kind, status_key)
			VALUES (?, ?, 1, 0, ?, ?, ?, ?, ?)`, e.ID, ExchangeOffered, e.Offer, e.MachineAID, e.ExpiresAt, e.Kind, e.StatusKey); err != nil {
			return fmt.Errorf("could not keep the restore exchange: %w", err)
		}
		return nil
	})
}

// MoveExchange moves a restore exchange from one state to another it stays
// live in, or answers ErrExchangeMoved.
func (s *SQLiteStore) MoveExchange(id, from, to string) error {
	return s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE founding_exchanges SET state = ? WHERE exchange_id = ? AND state = ? AND live = 1 AND kind != ?`,
			to, id, from, ExchangeKindFounding)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrExchangeMoved
		}
		return nil
	})
}

// BeginRestoring moves a restore exchange from opening to restoring and keeps
// with it the owner's approval text, which names the tip of the identity's
// log the restore rotates from. It is erased when the exchange ends.
func (s *SQLiteStore) BeginRestoring(id, approvalText string) error {
	return s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE founding_exchanges SET state = 'restoring', signed_text = ?
			WHERE exchange_id = ? AND state = 'opening' AND live = 1 AND kind = ?`, approvalText, id, ExchangeKindRestoreIdentity)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrExchangeMoved
		}
		return nil
	})
}

// RefuseRestoreStillPuttingBack records the code a restore was refused with
// while it is still restoring: what its import wrote has not been put back
// yet, so the exchange stays live until it has (EndRestoreExchange).
func (s *SQLiteStore) RefuseRestoreStillPuttingBack(id, refusal string) error {
	return s.durablyLocking("founding_exchanges", false, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE founding_exchanges SET refusal = ? WHERE exchange_id = ? AND live = 1 AND kind = ?`,
			refusal, id, ExchangeKindRestoreIdentity)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrExchangeMoved
		}
		return nil
	})
}

// EndRestoreExchange ends a restore exchange that is in one of the states
// from, in state, with the code it was refused with, keeping its identifier,
// kind, state, the identity it was for and the code. An exchange in any other
// state is left as it is (ErrExchangeMoved).
func (s *SQLiteStore) EndRestoreExchange(id string, from []string, state, refusal string) error {
	e, err := s.FoundingExchange(id)
	if err != nil {
		return err
	}
	if e.Kind == ExchangeKindFounding {
		return fmt.Errorf("%s is a founding, not a restore", id)
	}
	return s.endExchangeWith(id, from, state, false, refusal)
}
