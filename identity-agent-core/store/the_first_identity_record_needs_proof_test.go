package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/foundingproof/foundingprooftest"
)

// A first identity record is written only by one function, which
// needs proof that the stored seed derives the key in force.

func eventsOf(l *foundingprooftest.Log) []EventRecord {
	out := make([]EventRecord, 0, len(l.Events))
	for i, ev := range l.Events {
		out = append(out, EventRecord{AID: l.AID, SequenceNumber: i, EventType: "icp", EventJSON: string(l.Raw(i)),
			RawBytesB64: ev.RawB64, Signatures: ev.Sigs, CesrSignature: ev.Sigs[0], Timestamp: "2026-12-01T00:00:00Z"})
	}
	return out
}

func proofOf(t *testing.T, kind devicekind.Kind, seed []byte, l *foundingprooftest.Log) foundingproof.Proof {
	t.Helper()
	p, err := foundingproof.Check(foundingproof.Inputs{Kind: kind, Seed: seed, AID: l.AID, Log: l.Events})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAFirstIdentityRecordIsWrittenOnlyBehindItsProof(t *testing.T) {
	_, st := openStore(t)
	seed := bytes.Repeat([]byte{1}, 64)
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, false)
	state := IdentityState{AID: l.AID, PublicKey: "DWhatTheCallerSaid", NextKeyDigest: "EWhatTheCallerSaid",
		Created: "2026-12-01T00:00:00Z", EventCount: 1, DerivationIndex: 99, KeyGeneration: 7, HandedOver: true}

	// Saving does not create.
	if err := st.SaveIdentity(state); !errors.Is(err, ErrNoIdentityToUpdate) {
		t.Fatalf("a save created an identity record: %v", err)
	}
	// Nor does recording with no proof, or with the proof of another identity.
	if err := st.RecordFirstIdentity(state, foundingproof.Proof{}); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("an identity was recorded with no proof: %v", err)
	}
	other := foundingprooftest.Founded(foundingprooftest.Of(bytes.Repeat([]byte{2}, 64)), false)
	if err := st.RecordFirstIdentity(state, proofOf(t, devicekind.PersonsDevice, bytes.Repeat([]byte{2}, 64), other)); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("an identity was recorded with the proof of another: %v", err)
	}
	if got, _ := st.GetIdentity(); got != nil {
		t.Fatalf("a refused record left %+v", got)
	}

	// With its proof, and its log stored, it is recorded, and what the
	// record says of the key is what the proof established, whatever the
	// caller said.
	for _, ev := range eventsOf(l) {
		if err := st.SaveEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordFirstIdentity(state, proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetIdentity()
	if err != nil || got == nil {
		t.Fatalf("the identity was not recorded: %v", err)
	}
	if got.AID != l.AID || got.PublicKey != chain.Public(0) || got.NextKeyDigest != chain.Commitment(1) ||
		got.DerivationIndex != 0 || got.KeyGeneration != 0 || got.HandedOver || got.EventCount != 1 {
		t.Fatalf("the record says %+v, not what the proof established", got)
	}

	// It is recorded once.
	if err := st.RecordFirstIdentity(state, proofOf(t, devicekind.PersonsDevice, seed, l)); err == nil {
		t.Fatal("the same identity was recorded twice")
	}
	// A save updates it, and refuses a change of identifier.
	got.EventCount = 2
	if err := st.SaveIdentity(*got); err != nil {
		t.Fatalf("a save of the identity held: %v", err)
	}
	changed := *got
	changed.AID = other.AID
	if err := st.SaveIdentity(changed); !errors.Is(err, ErrIdentifierMayNotChange) {
		t.Fatalf("a save changed the identifier: %v", err)
	}
	if err := st.RecordFirstIdentity(IdentityState{AID: other.AID},
		proofOf(t, devicekind.PersonsDevice, bytes.Repeat([]byte{2}, 64), other)); !errors.Is(err, ErrIdentifierMayNotChange) {
		t.Fatalf("another identity was recorded over the one held: %v", err)
	}
	if after, _ := st.GetIdentity(); after == nil || after.AID != l.AID || after.EventCount != 2 {
		t.Fatalf("the record is %+v", after)
	}
}

// A log and its identity's first record are saved together or not at all.
func TestALogAndItsFirstRecordAreSavedTogetherOrNotAtAll(t *testing.T) {
	_, st := openStore(t)
	seed := bytes.Repeat([]byte{1}, 64)
	l := foundingprooftest.Founded(foundingprooftest.Of(seed), false)
	state := IdentityState{AID: l.AID, EventCount: 1}
	if err := st.SaveRestoredIdentity(eventsOf(l), state, foundingproof.Proof{}); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
		t.Fatalf("a log was saved with no proof of its identity: %v", err)
	}
	if evs, _ := st.GetEvents(l.AID); len(evs) != 0 {
		t.Fatal("a refused record left its events")
	}
	if err := st.SaveRestoredIdentity(eventsOf(l), state, proofOf(t, devicekind.Machine, seed, l)); err != nil {
		t.Fatal(err)
	}
	if evs, _ := st.GetEvents(l.AID); len(evs) != 1 {
		t.Fatal("the log was not saved with its identity")
	}
}

// aSnapshotHolding is the database of a device that holds the identity l,
// recorded behind its proof with seed, as a backup carries it.
func aSnapshotHolding(t *testing.T, seed []byte, l *foundingprooftest.Log) string {
	t.Helper()
	_, from := openStore(t)
	if err := from.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, Created: "2026-12-01T00:00:00Z", EventCount: 1},
		proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
		t.Fatal(err)
	}
	if err := from.SaveContact(ContactRecord{AID: "EAContactInTheBackup", Alias: "kept", Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	return snapshotOf(t, from)
}

// The database merge on a restore writes the identity row as every first
// record is written: behind proof that the seed stored here makes the key the
// backup's own log names, and is never cleared and copied as other rows are.
func TestARestoresMergeCopiesTheIdentityRowOnlyBehindItsProof(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, false)

	t.Run("the seed stored makes the key", func(t *testing.T) {
		_, into := openStore(t)
		if _, err := into.ImportSnapshotProving(aSnapshotHolding(t, seed, l), SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice}); err != nil {
			t.Fatal(err)
		}
		got, _ := into.GetIdentity()
		if got == nil || got.AID != l.AID || got.PublicKey != chain.Public(0) {
			t.Fatalf("the identity did not come back: %+v", got)
		}
	})
	t.Run("another seed is stored", func(t *testing.T) {
		_, into := openStore(t)
		_, err := into.ImportSnapshotProving(aSnapshotHolding(t, seed, l),
			SeedAndKind{Seed: bytes.Repeat([]byte{2}, 64), Kind: devicekind.PersonsDevice})
		if !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
			t.Fatalf("the merge copied an identity the stored seed does not make the key of: %v", err)
		}
		if got, _ := into.GetIdentity(); got != nil {
			t.Fatalf("a refused merge left %+v", got)
		}
		// Refused whole: nothing else of the backup came either.
		if c, _ := into.GetContact("EAContactInTheBackup"); c != nil {
			t.Fatal("a refused merge kept part of the backup")
		}
		if evs, _ := into.GetEvents(l.AID); len(evs) != 0 {
			t.Fatal("a refused merge kept the backup's key log")
		}
	})
	t.Run("the kind of device holds no identity", func(t *testing.T) {
		for _, kind := range []devicekind.Kind{devicekind.FrontEndOnly, devicekind.Undeclared} {
			_, into := openStore(t)
			if _, err := into.ImportSnapshotProving(aSnapshotHolding(t, seed, l), SeedAndKind{Seed: seed, Kind: kind}); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
				t.Fatalf("%q: %v", kind, err)
			}
		}
	})
	t.Run("no seed is given", func(t *testing.T) {
		_, into := openStore(t)
		if err := into.ImportSnapshot(aSnapshotHolding(t, seed, l)); err != nil {
			t.Fatal(err)
		}
		if got, _ := into.GetIdentity(); got != nil {
			t.Fatalf("the identity row was copied with nothing to prove it: %+v", got)
		}
		if c, _ := into.GetContact("EAContactInTheBackup"); c == nil {
			t.Fatal("the rest of the backup did not come")
		}
	})
	t.Run("the backup's log is not the identity's", func(t *testing.T) {
		_, from := openStore(t)
		if err := from.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, EventCount: 1},
			proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
			t.Fatal(err)
		}
		// The log replaced by a founding nobody signed.
		if _, err := from.db.Exec(`UPDATE kel SET signatures = '[]', cesr_signature = '' WHERE aid = ?`, l.AID); err != nil {
			t.Fatal(err)
		}
		_, into := openStore(t)
		if _, err := into.ImportSnapshotProving(snapshotOf(t, from), SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice}); !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
			t.Fatalf("an identity whose log does not verify was copied: %v", err)
		}
	})
	t.Run("this device holds the same identity", func(t *testing.T) {
		_, into := openStore(t)
		if err := into.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, EventCount: 5},
			proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
			t.Fatal(err)
		}
		// A restore in place: the record this device holds stands, and
		// nothing of the backup's is written over it.
		if err := into.ImportSnapshot(aSnapshotHolding(t, seed, l)); err != nil {
			t.Fatal(err)
		}
		if got, _ := into.GetIdentity(); got == nil || got.AID != l.AID || got.EventCount != 5 {
			t.Fatalf("a restore in place left %+v", got)
		}
	})
	t.Run("this device holds another identity", func(t *testing.T) {
		_, into := openStore(t)
		otherSeed := bytes.Repeat([]byte{3}, 64)
		other := foundingprooftest.Founded(foundingprooftest.Of(otherSeed), false)
		if err := into.SaveRestoredIdentity(eventsOf(other), IdentityState{AID: other.AID, EventCount: 1},
			proofOf(t, devicekind.PersonsDevice, otherSeed, other)); err != nil {
			t.Fatal(err)
		}
		_, err := into.ImportSnapshotProving(aSnapshotHolding(t, seed, l), SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice})
		if !errors.Is(err, ErrIdentifierMayNotChange) {
			t.Fatalf("a restore replaced the identity this device holds: %v", err)
		}
		if got, _ := into.GetIdentity(); got == nil || got.AID != other.AID {
			t.Fatalf("the identity held is now %+v", got)
		}
	})
}

// A put-back removes the identity record a restore wrote, and does not write
// one a snapshot holds over any other.
func TestAPutBackRemovesTheRecordARestoreWroteAndWritesNone(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	l := foundingprooftest.Founded(foundingprooftest.Of(seed), false)
	_, st := openStore(t)
	before := snapshotOf(t, st)
	if _, err := st.ImportSnapshotProving(aSnapshotHolding(t, seed, l), SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetIdentity(); got == nil {
		t.Fatal("the restore recorded no identity")
	}
	if err := st.PutBack(before); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetIdentity(); got != nil {
		t.Fatalf("after the put-back the store holds %+v", got)
	}
	if evs, _ := st.GetEvents(l.AID); len(evs) != 0 {
		t.Fatal("after the put-back the restored log is still there")
	}
	// A snapshot that holds an identity is not put back over an empty store:
	// that would write an identity record with no proof.
	if err := st.PutBack(aSnapshotHolding(t, seed, l)); !errors.Is(err, ErrSnapshotHoldsAnIdentity) {
		t.Fatalf("a put-back wrote an identity record: %v", err)
	}
	if got, _ := st.GetIdentity(); got != nil {
		t.Fatalf("a refused put-back left %+v", got)
	}
}

// A snapshot that holds an identity is not put back at all, over that same
// identity either: a put-back empties the key log, and the merge that follows
// takes no row of the identity held, so its log would be left empty. Nothing
// is changed.
func TestAPutBackOfASnapshotHoldingAnIdentityIsRefused(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	st, _, l := aStoreHoldingAnIdentity(t, seed)
	snap := snapshotOf(t, st)
	if err := st.PutBack(snap); !errors.Is(err, ErrSnapshotHoldsAnIdentity) {
		t.Fatalf("a snapshot holding the identity held was put back: %v", err)
	}
	if evs, _ := st.GetEvents(l.AID); len(evs) != 1 {
		t.Fatalf("after a refused put-back the key log holds %d events", len(evs))
	}
	if got, _ := st.GetIdentity(); got == nil || got.AID != l.AID {
		t.Fatalf("after a refused put-back the record is %+v", got)
	}
}

// The identity table is never copied like the others.
func TestTheGenericCopyRefusesTheIdentityTable(t *testing.T) {
	if singleRowCoreTables[identityTable] {
		t.Fatal("the identity table is among the tables cleared and copied")
	}
	if err := copyTable(nil, nil, nil, identityTable, false); err == nil {
		t.Fatal("the generic copy took the identity table")
	}
}

// identityTableWrite matches SQL that inserts into, updates or deletes from
// the identity table.
var identityTableWrite = regexp.MustCompile("(?is)\\b(insert\\s+(or\\s+\\w+\\s+)?into|replace\\s+into|update|delete\\s+from)\\s+(main\\.|restored\\.)?[\"`\\[]?identity[\"`\\]]?(\\s|\\(|$|;)")

// Nothing writes the identity table but the store's two functions, the
// removal a put-back makes of a record a restore wrote, and the migrations.
// This fails the build when any other code in this module does: a second
// writer is a way to record an identity that nothing proved.
func TestNothingElseWritesTheIdentityTable(t *testing.T) {
	allowed := map[string][]string{
		// SaveIdentity (updateIdentity) and RecordFirstIdentity
		// (recordFirstIdentity, with the replacement a test's made-up
		// identity is given in a test binary).
		filepath.Join("store", "the_first_identity_record_needs_proof.go"): {"func updateIdentity(", "func recordFirstIdentity(",
			// A made-up identity's record, in a test binary only.
			"func (s *SQLiteStore) saveAFixtureIdentity(", "func (s *SQLiteStore) SetNoLongerListed(",
			"func (s *SQLiteStore) SetRotatedElsewhere("},
		// The record an abandoned restore wrote, removed when it is put back.
		filepath.Join("store", "a_database_is_put_back_as_it_was.go"): {"func removeTheIdentityRecordOfARestorePutBack("},
		filepath.Join("store", "migrations.go"):                       nil,
	}
	root := ".."
	found := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		src := string(raw)
		for _, loc := range identityTableWrite.FindAllStringIndex(withoutComments(src), -1) {
			found++
			funcs, ok := allowed[rel]
			if !ok {
				t.Errorf("%s writes the identity table: %q", rel, strings.TrimSpace(withoutComments(src)[loc[0]:loc[1]]))
				continue
			}
			if funcs == nil {
				continue // the migrations
			}
			within := enclosingFunc(withoutComments(src), loc[0])
			if !containsPrefix(funcs, within) {
				t.Errorf("%s writes the identity table in %q, which is not one of its writers %v", rel, within, funcs)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found < 4 {
		t.Fatalf("only %d writes of the identity table were found, so this search no longer sees them", found)
	}
}

// withoutComments is Go source with its line comments blanked, keeping every
// offset, so a sentence about the table is not taken for a statement.
func withoutComments(src string) string {
	lines := strings.Split(src, "\n")
	inRaw := false
	for i, line := range lines {
		if !inRaw {
			if at := strings.Index(line, "//"); at >= 0 && strings.Count(line[:at], "`")%2 == 0 && strings.Count(line[:at], "\"")%2 == 0 {
				lines[i] = line[:at] + strings.Repeat(" ", len(line)-at)
			}
		}
		if strings.Count(line, "`")%2 == 1 {
			inRaw = !inRaw
		}
	}
	return strings.Join(lines, "\n")
}

// enclosingFunc is the declaration line of the function that holds offset at.
func enclosingFunc(src string, at int) string {
	start := strings.LastIndex(src[:at], "\nfunc ")
	if start < 0 {
		return ""
	}
	end := strings.Index(src[start+1:], "\n")
	return src[start+1 : start+1+end]
}

func containsPrefix(prefixes []string, s string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// The search above sees a write where there is one, in each form SQL here
// takes, and does not take other tables for it.
func TestTheSearchForIdentityTableWritesSeesThem(t *testing.T) {
	for _, sql := range []string{
		"INSERT INTO identity (rowid, aid) VALUES (1, ?)",
		"insert or replace into identity(aid) values (?)",
		"INSERT OR REPLACE INTO main.\"identity\" (aid) SELECT aid FROM restored.\"identity\"",
		"UPDATE identity SET aid = ?",
		"UPDATE identity\n\t\tSET aid = ?",
		"DELETE FROM identity",
		"DELETE FROM identity WHERE rowid = 1",
		"REPLACE INTO identity (aid) VALUES (?)",
	} {
		if !identityTableWrite.MatchString(sql) {
			t.Errorf("not seen as a write of the identity table: %q", sql)
		}
	}
	for _, sql := range []string{
		"SELECT aid FROM identity ORDER BY rowid LIMIT 1",
		"INSERT INTO identity_schema_migrations (version) VALUES (?)",
		"UPDATE machine_owner_identities SET kind = ?",
		"DELETE FROM identity_schema_migrations",
		"CREATE TABLE IF NOT EXISTS identity (aid TEXT)",
	} {
		if identityTableWrite.MatchString(sql) {
			t.Errorf("taken for a write of the identity table: %q", sql)
		}
	}
}
