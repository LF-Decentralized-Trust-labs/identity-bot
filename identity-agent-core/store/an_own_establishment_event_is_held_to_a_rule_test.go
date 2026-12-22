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

// aStoreHoldingAnIdentity is a store that holds the identity seed founded,
// recorded behind its proof, and holds its events to the rule a person's
// device sets: the seed makes them.
func aStoreHoldingAnIdentity(t *testing.T, seed []byte) (*SQLiteStore, foundingprooftest.Chain, *foundingprooftest.Log) {
	t.Helper()
	_, st := openStore(t)
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, false)
	if err := st.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, EventCount: 1},
		proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
		t.Fatal(err)
	}
	st.HoldOwnEstablishmentEventsTo(func(own IdentityState, raw []byte, held int) error {
		return foundingproof.CheckAnOwnEstablishment(seed, own.DerivationIndex, own.FoundingSalt, raw, held)
	})
	return st, chain, l
}

func theEventAt(l *foundingprooftest.Log, i int, says string) EventRecord {
	ev := l.Events[i]
	return EventRecord{AID: l.AID, SequenceNumber: i, EventType: says, EventJSON: string(l.Raw(i)),
		RawBytesB64: ev.RawB64, Signatures: ev.Sigs, CesrSignature: ev.Sigs[0], Timestamp: "2026-12-02T00:00:00Z"}
}

// An establishment event of the identity held is saved only if it passes the
// device's rule, by each way the store saves an event, and whatever type the
// record says it is. The identity's own next rotation is saved, the same
// event saved again is taken, and an event of another identity is not judged.
func TestAnEstablishmentEventOfTheIdentityHeldIsSavedOnlyUnderTheRule(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	st, chain, l := aStoreHoldingAnIdentity(t, seed)
	other := foundingprooftest.Of(bytes.Repeat([]byte{2}, 64))
	k1, _ := chain.Key(1)

	// A rotation that reveals the seed's next key and commits to another
	// seed's.
	away := foundingprooftest.Founded(chain, false).Rotate([]string{chain.Public(1)}, []string{other.Commitment(2)}, 1,
		foundingprooftest.Signature{Seed: k1})
	for what, save := range map[string]func(EventRecord) error{
		"SaveEvent":            st.SaveEvent,
		"SaveSupersedingEvent": st.SaveSupersedingEvent,
		"KeepEvents":           func(ev EventRecord) error { return st.KeepEvents(ev) },
	} {
		for _, says := range []string{"rot", "ixn", ""} {
			err := save(theEventAt(away, 1, says))
			if !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
				t.Fatalf("%s took a rotation the seed does not make, filed as %q: %v", what, says, err)
			}
			if evs, _ := st.GetEvents(l.AID); len(evs) != 1 {
				t.Fatalf("%s left %d events after a refusal", what, len(evs))
			}
		}
	}

	// The identity's own rotation, and the same event again.
	own := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1)
	for i := 0; i < 2; i++ {
		if err := st.SaveEvent(theEventAt(own, 1, "rot")); err != nil {
			t.Fatalf("the identity's own rotation, time %d: %v", i+1, err)
		}
	}
	// An interaction of the identity held, and a rotation of somebody else's
	// identity, are not this rule's to judge.
	theirs := foundingprooftest.Founded(other, false).RotateOwn(other, 1)
	if err := st.SaveEvent(theEventAt(theirs, 1, "rot")); err != nil {
		t.Fatalf("another identity's rotation: %v", err)
	}
	if err := st.SaveEvent(EventRecord{AID: l.AID, SequenceNumber: 2, EventType: "ixn",
		EventJSON: `{"t":"ixn","i":"` + l.AID + `","s":"2"}`}); err != nil {
		t.Fatalf("an interaction of the identity held: %v", err)
	}
}

// The identity record is moved only to a key its own stored log names, and
// where its keys are derived never changes: a save cannot name a key of the
// caller's choosing as the key in force.
func TestTheIdentityRecordIsMovedOnlyToAKeyItsLogNames(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	st, chain, l := aStoreHoldingAnIdentity(t, seed)
	other := foundingprooftest.Of(bytes.Repeat([]byte{2}, 64))
	held, _ := st.GetIdentity()

	for what, change := range map[string]func(*IdentityState){
		"another key":              func(s *IdentityState) { s.PublicKey = other.Public(0) },
		"another commitment":       func(s *IdentityState) { s.NextKeyDigest = other.Commitment(1) },
		"the key not yet in force": func(s *IdentityState) { s.PublicKey = chain.Public(1) },
		"another index":            func(s *IdentityState) { s.DerivationIndex = 7 },
		"a founding salt":          func(s *IdentityState) { s.FoundingSalt = []byte("a salt it never had") },
	} {
		moved := *held
		change(&moved)
		if err := st.SaveIdentity(moved); !errors.Is(err, ErrRecordDoesNotFollowItsKeyLog) {
			t.Fatalf("a save moved the record to %s: %v", what, err)
		}
	}
	if now, _ := st.GetIdentity(); now.PublicKey != held.PublicKey || now.NextKeyDigest != held.NextKeyDigest || now.DerivationIndex != 0 {
		t.Fatalf("a refused save changed the record: %+v", now)
	}
	// Once the log holds the rotation, the record follows it.
	own := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1)
	if err := st.SaveEvent(theEventAt(own, 1, "rot")); err != nil {
		t.Fatal(err)
	}
	moved := *held
	moved.PublicKey, moved.NextKeyDigest, moved.KeyGeneration, moved.EventCount = chain.Public(1), chain.Commitment(2), 1, 2
	if err := st.SaveIdentity(moved); err != nil {
		t.Fatalf("the record did not follow its log: %v", err)
	}
	_ = l
}

// A restored machine's record moves to the salt its new key was made through,
// and only in the save that moves the key on by exactly one generation: a
// whole salt, never one with the key left where it was, a generation skipped,
// or a salt of another size.
func TestTheSaltMovesOnlyWithTheKeyByOneGeneration(t *testing.T) {
	st, chain, _ := aStoreHoldingAnIdentity(t, bytes.Repeat([]byte{1}, 64))
	held, _ := st.GetIdentity()
	own := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1)
	if err := st.SaveEvent(theEventAt(own, 1, "rot")); err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{9}, 32)
	moved := *held
	moved.PublicKey, moved.NextKeyDigest, moved.KeyGeneration, moved.EventCount = chain.Public(1), chain.Commitment(2), 1, 2
	for what, change := range map[string]func(*IdentityState){
		"the key left where it was": func(s *IdentityState) { s.PublicKey, s.NextKeyDigest = held.PublicKey, held.NextKeyDigest },
		"the generation unmoved":    func(s *IdentityState) { s.KeyGeneration = 0 },
		"a salt of another size":    func(s *IdentityState) { s.FoundingSalt = salt[:16] },
	} {
		with := moved
		with.FoundingSalt = salt
		change(&with)
		if err := st.SaveIdentity(with); !errors.Is(err, ErrRecordDoesNotFollowItsKeyLog) {
			t.Fatalf("a save moved the salt with %s: %v", what, err)
		}
	}
	moved.FoundingSalt = salt
	if err := st.SaveIdentity(moved); err != nil {
		t.Fatalf("the record did not move to the new salt with its key: %v", err)
	}
	if now, _ := st.GetIdentity(); !bytes.Equal(now.FoundingSalt, salt) || now.KeyGeneration != 1 {
		t.Fatalf("the record is %+v", now)
	}
}

// The record follows its log with no exception. Where no log of the identity
// is stored, a save moves neither its key, its commitment, where its keys are
// derived, nor its generation. Where one is, the commitment is not emptied
// while the log commits to a key, the generation goes neither back nor past
// the establishment events the log holds, and a record handed over to its
// owners is not taken back.
func TestTheIdentityRecordFollowsItsKeyLogWithNoException(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	other := foundingprooftest.Of(bytes.Repeat([]byte{2}, 64))

	st, chain, _ := aStoreHoldingAnIdentity(t, seed)
	held, _ := st.GetIdentity()
	for what, change := range map[string]func(*IdentityState){
		"an empty commitment":              func(s *IdentityState) { s.NextKeyDigest = "" },
		"a generation past the log":        func(s *IdentityState) { s.KeyGeneration = 2 },
		"a generation before the founding": func(s *IdentityState) { s.KeyGeneration = -1 },
	} {
		moved := *held
		change(&moved)
		if err := st.SaveIdentity(moved); !errors.Is(err, ErrRecordDoesNotFollowItsKeyLog) {
			t.Fatalf("a save moved the record to %s: %v", what, err)
		}
	}
	handed := *held
	handed.HandedOver = true
	if err := st.SaveIdentity(handed); err != nil {
		t.Fatalf("marking the keys handed over: %v", err)
	}
	back := handed
	back.HandedOver = false
	if err := st.SaveIdentity(back); !errors.Is(err, ErrRecordDoesNotFollowItsKeyLog) {
		t.Fatalf("a save took back a hand-over: %v", err)
	}
	_ = chain

	// No log stored: nothing that says where the key is moves.
	st, chain, l := aStoreHoldingAnIdentity(t, seed)
	if _, err := st.db.Exec(`DELETE FROM kel WHERE aid = ?`, l.AID); err != nil {
		t.Fatal(err)
	}
	held, _ = st.GetIdentity()
	for what, change := range map[string]func(*IdentityState){
		"another key":        func(s *IdentityState) { s.PublicKey = other.Public(0) },
		"another commitment": func(s *IdentityState) { s.NextKeyDigest = other.Commitment(1) },
		"another index":      func(s *IdentityState) { s.DerivationIndex = 7 },
		"another generation": func(s *IdentityState) { s.KeyGeneration = 1 },
	} {
		moved := *held
		change(&moved)
		if err := st.SaveIdentity(moved); !errors.Is(err, ErrRecordDoesNotFollowItsKeyLog) {
			t.Fatalf("with no log stored, a save moved the record to %s: %v", what, err)
		}
	}
	// What says nothing of the key is still saved.
	counted := *held
	counted.EventCount = 3
	if err := st.SaveIdentity(counted); err != nil {
		t.Fatalf("with no log stored, a save of the event count: %v", err)
	}
	_ = chain
}

// A restore onto a store that already holds the identity takes neither the
// identity's key log nor its record from the backup. Here the backup's
// database holds the same identity with a rotation to another seed's key and
// a record that names that key: neither is written, with or without a seed to
// prove anything with, and the rest of the backup is restored.
func TestARestoreInPlaceTakesNeitherTheKeyLogNorTheRecordFromTheBackup(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	into, chain, l := aStoreHoldingAnIdentity(t, seed)
	other := foundingprooftest.Of(bytes.Repeat([]byte{2}, 64))
	k1, _ := chain.Key(1)
	away := foundingprooftest.Founded(chain, false).Rotate([]string{chain.Public(1)}, []string{other.Commitment(2)}, 1,
		foundingprooftest.Signature{Seed: k1})

	_, from := openStore(t)
	if err := from.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, EventCount: 1},
		proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
		t.Fatal(err)
	}
	// A store on its own holds events to no rule, as whoever writes a backup
	// file by hand is held to none.
	if err := from.SaveEvent(theEventAt(away, 1, "rot")); err != nil {
		t.Fatal(err)
	}
	if err := RecordAFixtureIdentity(from, IdentityState{AID: l.AID, PublicKey: chain.Public(1),
		NextKeyDigest: other.Commitment(2), KeyGeneration: 1, EventCount: 2, HandedOver: true}); err != nil {
		t.Fatal(err)
	}
	if err := from.SaveContact(ContactRecord{AID: "EAContactInTheBackup", Alias: "kept", Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	backup := snapshotOf(t, from)

	held, _ := into.GetIdentity()
	for what, restore := range map[string]func() error{
		"with no seed given": func() error { return into.ImportSnapshot(backup) },
		"with the seed given": func() error {
			_, err := into.ImportSnapshotProving(backup, SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice})
			return err
		},
	} {
		if err := restore(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if evs, _ := into.GetEvents(l.AID); len(evs) != 1 {
			t.Fatalf("%s: the key log of the identity held now holds %d events", what, len(evs))
		}
		now, _ := into.GetIdentity()
		if now.PublicKey != held.PublicKey || now.NextKeyDigest != held.NextKeyDigest || now.KeyGeneration != 0 || now.HandedOver {
			t.Fatalf("%s: the record of the identity held is now %+v", what, now)
		}
	}
	if c, _ := into.GetContact("EAContactInTheBackup"); c == nil {
		t.Fatal("the rest of the backup was not restored")
	}
}

// A backup that lists the identity this store holds among the owner
// identities a machine keeps does not get the identity's key log taken by
// that road either: the merge of owner identities' logs leaves the log of the
// identity held alone.
func TestABackupNamingTheIdentityHeldAsAnOwnerIdentityDoesNotExtendItsKeyLog(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	into, chain, l := aStoreHoldingAnIdentity(t, seed)
	other := foundingprooftest.Of(bytes.Repeat([]byte{2}, 64))
	k1, _ := chain.Key(1)
	away := foundingprooftest.Founded(chain, false).Rotate([]string{chain.Public(1)}, []string{other.Commitment(2)}, 1,
		foundingprooftest.Signature{Seed: k1})

	_, from := openStore(t)
	if err := from.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, EventCount: 1},
		proofOf(t, devicekind.PersonsDevice, seed, l)); err != nil {
		t.Fatal(err)
	}
	if err := from.SaveEvent(theEventAt(away, 1, "rot")); err != nil {
		t.Fatal(err)
	}
	rememberDrawnOwner(t, from, l.AID, 7, "individual")
	if err := into.ImportSnapshot(snapshotOf(t, from)); err != nil {
		t.Logf("the restore was refused: %v", err)
	}
	if evs, _ := into.GetEvents(l.AID); len(evs) != 1 {
		t.Fatalf("the key log of the identity held now holds %d events", len(evs))
	}
}

// keyLogTableWrite matches SQL that inserts into, updates or deletes from the
// key log table (and not the table of superseded events beside it).
var keyLogTableWrite = regexp.MustCompile("(?is)\\b(insert\\s+(or\\s+\\w+\\s+)?into|replace\\s+into|update|delete\\s+from)\\s+(main\\.)?[\"`\\[]?kel[\"`\\]]?(\\s|\\(|$|;)")

// Nothing writes the key log table but the store's one insert, the two
// functions that move superseded events out of it, the deletion of a contact
// with our own identifier's log for it, the merge of an owner
// identity's log, the first identity record's making its stored log the log
// its proof checked, and the migrations. And nothing calls that insert but
// saveEvent, which holds an event of the identity held to the device's rule,
// and that merge, which is of other identities' logs. This fails the build
// when any other code in this module does either: a second way into the key
// log is a route the rule does not see.
func TestNothingElseWritesTheKeyLogTable(t *testing.T) {
	writers := map[string][]string{
		filepath.Join("store", "sqlite_store.go"): {"func insertEvent(", "func (s *SQLiteStore) SaveSupersedingEvent(",
			"func (s *SQLiteStore) SetAsideEventsFrom(", "func (s *SQLiteStore) DeleteContactAndOurLog("},
		filepath.Join("store", "a_restored_database_merges_into_this_one.go"): {"func mergeOwnerIdentity("},
		filepath.Join("store", "the_first_identity_record_needs_proof.go"):    {"func theStoredLogIsTheProvedLog("},
		filepath.Join("store", "migrations.go"):                               nil,
	}
	inserters := map[string][]string{
		filepath.Join("store", "an_own_establishment_event_is_held_to_a_rule.go"): {"func (s *SQLiteStore) saveEvent("},
		filepath.Join("store", "a_restored_database_merges_into_this_one.go"):     {"func mergeOwnerIdentity("},
	}
	anInsert := regexp.MustCompile(`\binsertEvent\(`)
	root := ".."
	writes, inserts := 0, 0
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
		src := withoutComments(string(raw))
		for _, loc := range keyLogTableWrite.FindAllStringIndex(src, -1) {
			writes++
			funcs, ok := writers[rel]
			if !ok {
				t.Errorf("%s writes the key log table: %q", rel, strings.TrimSpace(src[loc[0]:loc[1]]))
				continue
			}
			if within := enclosingFunc(src, loc[0]); funcs != nil && !containsPrefix(funcs, within) {
				t.Errorf("%s writes the key log table in %q, which is not one of its writers %v", rel, within, funcs)
			}
		}
		for _, loc := range anInsert.FindAllStringIndex(src, -1) {
			within := enclosingFunc(src, loc[0])
			if strings.HasPrefix(within, "func insertEvent(") {
				continue // its own declaration
			}
			inserts++
			if !containsPrefix(inserters[rel], within) {
				t.Errorf("%s calls insertEvent in %q: an event is saved through saveEvent, which holds it to the rule", rel, within)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if writes < 5 || inserts != 2 {
		t.Fatalf("found %d writes of the key log table and %d calls of its insert, so this search no longer sees them", writes, inserts)
	}
}

// The search sees a write of the key log table in each form SQL here takes,
// and does not take the table of superseded events for it.
func TestTheSearchForKeyLogWritesSeesThem(t *testing.T) {
	for _, sql := range []string{"INSERT INTO kel (aid) VALUES (?)", "insert or replace into main.kel(aid) values (?)",
		"DELETE FROM kel WHERE aid = ?", "UPDATE kel SET signatures = ''", `DELETE FROM main."kel" WHERE aid = ?`} {
		if !keyLogTableWrite.MatchString(sql) {
			t.Errorf("not seen as a write of the key log table: %s", sql)
		}
	}
	for _, sql := range []string{"INSERT OR IGNORE INTO kel_superseded (aid) SELECT aid FROM kel", "SELECT * FROM kel", "DELETE FROM kel_superseded"} {
		if keyLogTableWrite.MatchString(sql) {
			t.Errorf("taken for a write of the key log table: %s", sql)
		}
	}
}
