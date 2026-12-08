package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// An owner's device signs at most one rotation of an organisation from each
// establishment event of the organisation's key history (ADR-087 Amendment 6,
// rule 6).
//
// A rotation meets the next threshold its log's newest establishment event
// committed to, and it can go in two places of the log: after its end, or
// straight after that establishment event, superseding the interactions after
// it. Both open the same committed owner keys. Two different rotations an
// owner signed from one establishment event give the organisation two
// histories, and witnesses shown them in different orders disagree about
// which is the organisation's. So what the device signs from each
// establishment event is written down, durably, before the signature exists,
// and kept for good: whichever request asks next (another invitation into an
// ownership change, a replacement of the organisation's machine, a restore the
// owner approved), the device signs that same event again, and nothing else
// from that establishment event.
//
// The check in KeepTheRotationSignedAt is the rule, in this database. As with
// an owner identity's own reservations
// (an_owner_log_is_extended_only_at_a_reserved_place.go), it does not hold
// across databases: a device restored from a backup made before it signed has
// no row for that establishment event. What stops a second event then is the
// organisation's log as its witnesses hold it, read again before signing.
//
// A rotation the device signed can go unfinished: the organisation's machine
// may never add its own signature, and the organisation's log then stays at
// that establishment event. So the record is not a lock for ever. With the
// person's confirmation, the device keeps a different rotation from the same
// establishment event once every rotation it signed from it is past the
// bound its caller gives (KeepTheRotationSignedAbandoningTheEarlier), and
// those are recorded as abandoned (abandoned_at) in the same transaction. An
// abandoned rotation is never signed again. Whether the witnesses hold a
// rotation after that event is the caller's to check first.

// ErrAnotherRotationSignedThere is an establishment event of an organisation's
// key history from which this device already signed a different rotation.
var ErrAnotherRotationSignedThere = errors.New("this device already signed a different rotation from that establishment event of the organisation's key history")

// ErrTheEarlierRotationIsTooRecent is a rotation this device signed from the
// same establishment event that is still within its bound, so it is not
// abandoned for another.
var ErrTheEarlierRotationIsTooRecent = errors.New("the rotation this device signed earlier from that establishment event is still within its bound")

// ErrTheRotationWasAbandoned is a rotation this device signed and then
// recorded as abandoned, for a different one from the same establishment
// event. It is never signed again.
var ErrTheRotationWasAbandoned = errors.New("this device recorded that rotation as abandoned, and does not sign it again")

// AnOwnersRotationSignature is a rotation of an organisation one owner
// identity on this device signed, where it goes, and where in the event the
// signature goes.
type AnOwnersRotationSignature struct {
	OrganisationAID string
	// EstSN and EstDigest name the newest establishment event of the log the
	// rotation follows: the one whose next threshold it meets. A device signs
	// one rotation from each.
	EstSN     uint64
	EstDigest string
	// SN is the rotation's own sequence number.
	SN uint64
	// PriorDigest is the digest of the event the rotation follows.
	PriorDigest string
	// Digest is the digest of the rotation signed.
	Digest   string
	OwnerAID string
	// Generation is the owner key's generation; Index the place of the key in
	// the rotation's keys; Ondex the place, in the next keys of the event
	// before, of the digest the key opens, meaningless where CurrentOnly.
	Generation  uint32
	Index       int
	Ondex       int
	CurrentOnly bool
	// Abandoned is a rotation this device recorded as abandoned, for a
	// different one from the same establishment event.
	Abandoned bool
}

// RotationSigned is how owner signed the rotation digest of organisation, or
// nil where it did not.
func (s *SQLiteStore) RotationSigned(organisation, digest, owner string) (*AnOwnersRotationSignature, error) {
	r := AnOwnersRotationSignature{OrganisationAID: organisation, Digest: digest, OwnerAID: owner}
	var current int
	var abandoned string
	err := s.db.QueryRow(`SELECT est_seq_num, est_digest, seq_num, prior_digest, generation, key_index, ondex, current_only, abandoned_at
		FROM owner_rotation_signatures WHERE organisation_aid = ? AND digest = ? AND owner_aid = ?`,
		organisation, digest, owner).Scan(&r.EstSN, &r.EstDigest, &r.SN, &r.PriorDigest, &r.Generation, &r.Index, &r.Ondex, &current, &abandoned)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("could not read what this device signed: %w", err)
	}
	r.CurrentOnly, r.Abandoned = current != 0, abandoned != ""
	return &r, nil
}

// AnotherRotationSignedFrom is whether any owner identity on this device
// signed a rotation of organisation other than digest from the establishment
// event estDigest, and has not recorded it as abandoned.
func (s *SQLiteStore) AnotherRotationSignedFrom(organisation, estDigest, digest string) (bool, error) {
	var other string
	switch err := s.db.QueryRow(`SELECT digest FROM owner_rotation_signatures
		WHERE organisation_aid = ? AND est_digest = ? AND digest <> ? AND abandoned_at = '' LIMIT 1`,
		organisation, estDigest, digest).Scan(&other); {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("could not read what this device signed: %w", err)
	}
	return true, nil
}

// KeepTheRotationSignedAt records that r.OwnerAID signs r.Digest, a rotation
// from the establishment event r.EstDigest, on disk before it returns, and
// returns how it signs it: r itself, or the record already kept for that
// owner and that rotation, which is never replaced. It refuses with
// ErrAnotherRotationSignedThere where any owner identity on this device signed
// a different rotation from that establishment event, not abandoned, and with
// ErrTheRotationWasAbandoned where r.Digest was recorded as abandoned. A
// caller signs only what is returned.
func (s *SQLiteStore) KeepTheRotationSignedAt(r AnOwnersRotationSignature) (AnOwnersRotationSignature, error) {
	return s.keepTheRotationSigned(r, time.Time{})
}

// KeepTheRotationSignedAbandoningTheEarlier is KeepTheRotationSignedAt for a
// rotation the person confirmed should take the place of the one this device
// signed earlier from the same establishment event. Every different rotation
// kept from that event, and not abandoned, must have been signed before
// signedBefore (ErrTheEarlierRotationIsTooRecent otherwise); they are then
// recorded as abandoned, in the same transaction as r is kept.
func (s *SQLiteStore) KeepTheRotationSignedAbandoningTheEarlier(r AnOwnersRotationSignature, signedBefore time.Time) (AnOwnersRotationSignature, error) {
	if signedBefore.IsZero() {
		return AnOwnersRotationSignature{}, fmt.Errorf("abandoning an earlier rotation needs the bound it must be past")
	}
	return s.keepTheRotationSigned(r, signedBefore)
}

// keepTheRotationSigned keeps r, abandoning the earlier rotations from its
// establishment event where signedBefore is set and they are past it.
func (s *SQLiteStore) keepTheRotationSigned(r AnOwnersRotationSignature, signedBefore time.Time) (AnOwnersRotationSignature, error) {
	if r.OrganisationAID == "" || r.EstDigest == "" || r.PriorDigest == "" || r.Digest == "" || r.OwnerAID == "" {
		return AnOwnersRotationSignature{}, fmt.Errorf("a signed rotation names the organisation, the establishment event it follows, the event before it, its digest and the owner")
	}
	inForce := r
	r.Abandoned = false
	now := time.Now().UTC()
	err := s.durablyLocking("owner_rotation_signatures", false, func(tx *sql.Tx) error {
		var abandoned int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM owner_rotation_signatures
			WHERE organisation_aid = ? AND digest = ? AND abandoned_at <> ''`, r.OrganisationAID, r.Digest).Scan(&abandoned); err != nil {
			return fmt.Errorf("could not read what this device signed: %w", err)
		}
		if abandoned > 0 {
			return fmt.Errorf("%w: %s", ErrTheRotationWasAbandoned, r.Digest)
		}
		rows, err := tx.Query(`SELECT digest, signed_at FROM owner_rotation_signatures
			WHERE organisation_aid = ? AND est_digest = ? AND digest <> ? AND abandoned_at = ''`,
			r.OrganisationAID, r.EstDigest, r.Digest)
		if err != nil {
			return fmt.Errorf("could not read what this device signed: %w", err)
		}
		var earlier string
		tooRecent := false
		for rows.Next() {
			var digest, signedAt string
			if err := rows.Scan(&digest, &signedAt); err != nil {
				rows.Close()
				return fmt.Errorf("could not read what this device signed: %w", err)
			}
			earlier = digest
			at, err := time.Parse(time.RFC3339, signedAt)
			if err != nil || !at.Before(signedBefore) {
				tooRecent = true
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return fmt.Errorf("could not read what this device signed: %w", err)
		}
		switch {
		case earlier == "":
		case signedBefore.IsZero():
			return fmt.Errorf("%w: %s, from the establishment event at %d", ErrAnotherRotationSignedThere, earlier, r.EstSN)
		case tooRecent:
			return fmt.Errorf("%w: %s, from the establishment event at %d", ErrTheEarlierRotationIsTooRecent, earlier, r.EstSN)
		default:
			if _, err := tx.Exec(`UPDATE owner_rotation_signatures SET abandoned_at = ?
				WHERE organisation_aid = ? AND est_digest = ? AND digest <> ? AND abandoned_at = ''`,
				now.Format(time.RFC3339), r.OrganisationAID, r.EstDigest, r.Digest); err != nil {
				return fmt.Errorf("could not record the earlier rotation as abandoned: %w", err)
			}
		}
		var current int
		switch err := tx.QueryRow(`SELECT est_seq_num, est_digest, seq_num, prior_digest, generation, key_index, ondex, current_only
			FROM owner_rotation_signatures WHERE organisation_aid = ? AND digest = ? AND owner_aid = ?`,
			r.OrganisationAID, r.Digest, r.OwnerAID).Scan(&inForce.EstSN, &inForce.EstDigest, &inForce.SN, &inForce.PriorDigest,
			&inForce.Generation, &inForce.Index, &inForce.Ondex, &current); {
		case err == nil:
			inForce.CurrentOnly = current != 0
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("could not read what this device signed: %w", err)
		}
		current = 0
		if r.CurrentOnly {
			current = 1
		}
		if _, err := tx.Exec(`INSERT INTO owner_rotation_signatures
			(organisation_aid, est_seq_num, est_digest, seq_num, prior_digest, owner_aid, digest, generation, key_index, ondex, current_only, signed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.OrganisationAID, r.EstSN, r.EstDigest, r.SN, r.PriorDigest, r.OwnerAID, r.Digest, r.Generation, r.Index, r.Ondex, current,
			now.Format(time.RFC3339)); err != nil {
			return fmt.Errorf("could not record the rotation this device signs: %w", err)
		}
		return nil
	})
	if err != nil {
		return AnOwnersRotationSignature{}, err
	}
	return inForce, nil
}
