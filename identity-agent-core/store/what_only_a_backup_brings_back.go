package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"fmt"
	"hash"
)

// What only a backup brings back.
//
// Most of what an Identity Agent holds can be had again without its newest
// backup. Its keys come from the root seed, which the recovery words make. Its
// own key history comes from its witnesses, which a restore reads
// (ADR-061 section 10). What it was given by others can be given again.
//
// Some of what it holds comes from neither. It was drawn at random on this
// device, or decided here and written nowhere else:
//
//   - an owner identity: the 32 drawn bytes its key is made from, the
//     Identity Agent it anchors, whether it was given up, whether its log is
//     known to hold two events at one place, and every place of its log this
//     device reserved (ADR-087);
//   - each Identity Agent this device checked is founded and anchored by one
//     of its owner identities, with its standing and the key its backups are
//     signed with: the last step of a founding or a claim, without which the
//     owner identity is named by that Identity Agent and does not own it;
//   - the one rotation of an organisation an owner identity signed from each
//     establishment event (an_owner_signs_one_rotation_from_each_establishment_event.go):
//     a device restored without it could sign another from the same event;
//   - a contact's own identifier with this identity, and the 32 drawn bytes
//     its key is made from (ADR-089 Amendment 1), and the events after the
//     founding in that identifier's key log, which no witness holds;
//   - of this identity's own key path, what its witnessed log does not give:
//     its index on the root seed, the founding salt of an identity founded by
//     an exchange or restored by its owners' approval, and whether its keys
//     were handed to its owners.
//
// A backup made before one of these changed restores a device that does not
// have it, and nothing else supplies it. An owner identity is the plainest
// case: a device restored from a backup made before it founded an
// organisation holds no record of the owner identity, and is not its owner.
//
// So a backup is made again whenever any of this changes, and the digest
// below is how that is known: it is taken over all of it, and differs when
// any of it does.
//
// The digest also takes in the identity's identifier, key, next key digest
// and generation. A restore reads those from the witnessed log, so they are
// not in the list above. They are in the digest so that a copy is made again
// after a rotation: a copy that holds the current key opens with less work
// than one that has to be brought forward.
//
// Whether there is any of it is asked apart from the digest. Every founded
// identity has an index and a generation, and an identity that holds nothing
// else in the list is the one its recovery words and its witnesses restore.
// So "any" is: an owner identity, a rotation signed as one, a contact's own
// identifier, or a founding salt.

// WhatOnlyABackupBringsBack is a digest of everything listed above, and
// whether there is any of it. Two calls give the same digest exactly when
// none of it changed between them.
func (s *SQLiteStore) WhatOnlyABackupBringsBack() (digest []byte, any bool, err error) {
	h := sha256.New()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	owners, err := digestRows(tx, h, "owner identity",
		`SELECT aid, key_scheme, key_bytes, kind, anchored_m, given_up_for, duplicitous_at
		 FROM machine_owner_identities ORDER BY aid`, 7)
	if err != nil {
		return nil, false, err
	}
	if _, err := digestRows(tx, h, "owner log",
		`SELECT owner_aid, seq_num, digest, state
		 FROM owner_log_reservations ORDER BY owner_aid, seq_num`, 4); err != nil {
		return nil, false, err
	}
	if _, err := digestRows(tx, h, "owned",
		`SELECT aid, signs_as_aid, owner_aid, standing
		 FROM adopted_agents ORDER BY aid`, 4); err != nil {
		return nil, false, err
	}
	rotations, err := digestRows(tx, h, "owner rotation",
		`SELECT organisation_aid, est_seq_num, est_digest, seq_num, prior_digest, owner_aid, digest,
		        generation, key_index, ondex, current_only, abandoned_at
		 FROM owner_rotation_signatures ORDER BY organisation_aid, est_digest, owner_aid, digest`, 12)
	if err != nil {
		return nil, false, err
	}
	contacts, err := digestRows(tx, h, "contact",
		`SELECT aid, relationship_aid, key_scheme, key_bytes
		 FROM contacts WHERE key_bytes IS NOT NULL ORDER BY aid`, 4)
	if err != nil {
		return nil, false, err
	}
	// The founding is left out: it is made again from the row above.
	if _, err := digestRows(tx, h, "contact log",
		`SELECT aid, seq_num, raw_bytes_b64 FROM kel
		 WHERE seq_num > 0 AND aid IN (SELECT relationship_aid FROM contacts WHERE key_bytes IS NOT NULL)
		 ORDER BY aid, seq_num`, 3); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}

	id, err := s.GetIdentity()
	if err != nil {
		return nil, false, fmt.Errorf("could not read the identity: %w", err)
	}
	salted := false
	if id != nil {
		digestField(h, "identity")
		digestField(h, id.AID)
		digestField(h, id.PublicKey)
		digestField(h, id.NextKeyDigest)
		digestField(h, fmt.Sprint(id.DerivationIndex))
		digestField(h, fmt.Sprint(id.KeyGeneration))
		digestField(h, fmt.Sprint(id.HandedOver))
		digestField(h, string(id.FoundingSalt))
		salted = len(id.FoundingSalt) > 0
	}
	return h.Sum(nil), owners > 0 || rotations > 0 || contacts > 0 || salted, nil
}

// digestRows writes every row of query into h, under name, and returns how
// many there were. Each value is written with its length, and a NULL apart
// from an empty value, so no two different sets of rows write the same bytes.
func digestRows(tx *sql.Tx, h hash.Hash, name, query string, columns int) (int, error) {
	rows, err := tx.Query(query)
	if err != nil {
		return 0, fmt.Errorf("could not read the %s rows: %w", name, err)
	}
	defer rows.Close()
	values := make([]sql.RawBytes, columns)
	into := make([]any, columns)
	for i := range values {
		into[i] = &values[i]
	}
	n := 0
	for rows.Next() {
		if err := rows.Scan(into...); err != nil {
			return 0, fmt.Errorf("could not read a %s row: %w", name, err)
		}
		digestField(h, name)
		for _, v := range values {
			if v == nil {
				h.Write([]byte{0})
				continue
			}
			h.Write([]byte{1})
			digestField(h, string(v))
		}
		n++
	}
	return n, rows.Err()
}

// digestField writes v into h after its length.
func digestField(h hash.Hash, v string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(v)))
	h.Write(length[:])
	h.Write([]byte(v))
}
