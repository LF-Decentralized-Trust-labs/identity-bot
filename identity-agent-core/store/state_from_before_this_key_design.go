package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"identity-agent-core/keyderivation"
)

// State from before the key derivation contract's Amendment 1 is not
// supported (ADR-089 Amendment 1, decision 14): a contact whose identifier of
// ours, or an owner identity whose key, was made at an index of the earlier
// tree (key scheme 0) is never read. A store that holds one is refused as a
// whole, where it is opened and where a backup of it would be restored, rather
// than each such row failing on its own where its key is next wanted.

// ErrStateFromBeforeThisKeyDesign refuses a store, or a backup of one, that
// holds state made before this key design. The Identity Agent that holds it is
// founded again: a person's device from its recovery words, which make the
// same identity, and a machine by its owner.
var ErrStateFromBeforeThisKeyDesign = errors.New("state_from_before_this_key_design")

// EarlierSchemeRows names what this store holds that was made at an index of
// the earlier tree, one line per kind of row. None is the supported case.
func (s *SQLiteStore) EarlierSchemeRows() ([]string, error) {
	return earlierSchemeRowsIn(s.db, "main")
}

// earlierSchemeRowsIn is EarlierSchemeRows for the database attached as
// schema, or opened on its own as main.
func earlierSchemeRowsIn(db *sql.DB, schema string) ([]string, error) {
	checks := []struct{ what, query string }{
		{"contacts whose identifier of ours was made at an index",
			`SELECT COUNT(*) FROM ` + schema + `.contacts WHERE key_scheme = 0 AND relationship_aid <> ''`},
		{"owner identities made at an index",
			`SELECT COUNT(*) FROM ` + schema + `.machine_owner_identities WHERE key_scheme = 0`},
	}
	var found []string
	for _, c := range checks {
		var n int
		if err := db.QueryRow(c.query).Scan(&n); err != nil {
			return nil, fmt.Errorf("whether this store holds %s could not be read: %w", c.what, err)
		}
		if n > 0 {
			found = append(found, fmt.Sprintf("%s (%d)", c.what, n))
		}
	}
	return found, nil
}

// The record files, kept beside the database in the data directory, that
// record how a key is made. They are named here so the check at start and the
// check of a backup's files read the same list.
const (
	AssetsFile                = "assets.json"
	PrivateRelayEnrolmentFile = "relay-enrollment.json"
	PublicRelayEnrolmentFile  = "relay-public-enrollment.json"
	WitnessingKeyFile         = "witness_signing.json"
	LogSignerFile             = "invocation_signer.json"
)

// BrowserKeySignInsFile records which browser's or installed front end's key
// speaks for whom: who is signed in. The server keeps it and the backup leaves
// it out, by this one name.
const BrowserKeySignInsFile = "browser_key_sign_ins.json"

// earlierSchemeRecordFiles are the files EarlierSchemeFile reads.
var earlierSchemeRecordFiles = []string{AssetsFile, PrivateRelayEnrolmentFile, PublicRelayEnrolmentFile, WitnessingKeyFile, LogSignerFile}

// earlierSchemeRecordFile is which of them rel names, or "". Compared without
// regard to case, as a file system that ignores case would open it.
func earlierSchemeRecordFile(rel string) string {
	for _, f := range earlierSchemeRecordFiles {
		if strings.EqualFold(rel, f) {
			return f
		}
	}
	return ""
}

// EarlierSchemeFile names what one record file holds that was made at an
// index of the earlier tree, or "" where it holds nothing of the kind (or is
// not one of these files, or cannot be read: whatever reads it reports that).
// rel is the file's path in the data directory, with forward slashes. A key
// scheme this build does not know is not taken for the earlier one: it is
// refused where its key would be made, as a later build's.
func EarlierSchemeFile(rel string, raw []byte) string {
	earlier := func(scheme int) bool {
		return errors.Is(keyderivation.CheckScheme(scheme), keyderivation.ErrEarlierScheme)
	}
	var rec struct {
		AID    string `json:"aid"`
		Scheme int    `json:"scheme"`
	}
	record := func(what string) string {
		if json.Unmarshal(raw, &rec) != nil || rec.AID == "" || !earlier(rec.Scheme) {
			return ""
		}
		return what
	}
	switch earlierSchemeRecordFile(rel) {
	case AssetsFile:
		var held map[string]struct {
			SigningIndex int `json:"signing_index"`
			KeyScheme    int `json:"key_scheme"`
		}
		if json.Unmarshal(raw, &held) != nil {
			return ""
		}
		n := 0
		for _, a := range held {
			// An asset with no signing index and no scheme was enrolled with
			// a key held elsewhere, which is current.
			if a.SigningIndex != 0 && earlier(a.KeyScheme) {
				n++
			}
		}
		if n == 0 {
			return ""
		}
		return fmt.Sprintf("assets whose key was made at an index (%d)", n)
	case PrivateRelayEnrolmentFile:
		return record("a private URL relay enrolment made at an index")
	case PublicRelayEnrolmentFile:
		return record("a public URL relay enrolment made at an index")
	case WitnessingKeyFile:
		return record("a witnessing key made at an index")
	case LogSignerFile:
		return record("a log signer made at an index")
	}
	return ""
}

// EarlierSchemeFiles is EarlierSchemeFile for each record file in dataDir.
func EarlierSchemeFiles(dataDir string) []string {
	var found []string
	for _, rel := range earlierSchemeRecordFiles {
		raw, err := os.ReadFile(filepath.Join(dataDir, rel))
		if err != nil {
			continue
		}
		if what := EarlierSchemeFile(rel, raw); what != "" {
			found = append(found, what)
		}
	}
	return found
}
