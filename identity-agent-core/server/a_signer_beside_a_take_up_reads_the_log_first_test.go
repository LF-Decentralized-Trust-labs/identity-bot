package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
)

// aMomentOfTheStore is what the store holds of the identity between two writes.
type aMomentOfTheStore struct {
	identity store.IdentityState
	events   []store.EventRecord
}

// aStoreThatKeepsItsMoments is a store that notes what it holds of the
// identity before the first write that moves it, and after each one.
type aStoreThatKeepsItsMoments struct {
	store.Store
	t       *testing.T
	moments []aMomentOfTheStore
}

func (s *aStoreThatKeepsItsMoments) note(err error) error {
	id, ierr := s.Store.GetIdentity()
	if ierr != nil || id == nil {
		s.t.Fatalf("the identity cannot be read: %v", ierr)
	}
	events, eerr := s.Store.GetEvents(id.AID)
	if eerr != nil {
		s.t.Fatal(eerr)
	}
	s.moments = append(s.moments, aMomentOfTheStore{identity: *id, events: events})
	return err
}

func (s *aStoreThatKeepsItsMoments) SetRotatedElsewhere(aid, said string) error {
	return s.note(s.Store.SetRotatedElsewhere(aid, said))
}

func (s *aStoreThatKeepsItsMoments) SaveEvent(ev store.EventRecord) error {
	return s.note(s.Store.SaveEvent(ev))
}

func (s *aStoreThatKeepsItsMoments) SaveSupersedingEvent(ev store.EventRecord) error {
	return s.note(s.Store.SaveSupersedingEvent(ev))
}

func (s *aStoreThatKeepsItsMoments) SaveIdentity(id store.IdentityState) error {
	return s.note(s.Store.SaveIdentity(id))
}

// aStoreReadAcrossMoments answers each read of the identity's record or log
// from the moment its turn names, and every read after the turns from the
// last moment: a reader beside whom the writes went on between its reads.
type aStoreReadAcrossMoments struct {
	store.Store
	moments []aMomentOfTheStore
	turns   []int
	reads   int
}

func (s *aStoreReadAcrossMoments) next() aMomentOfTheStore {
	at := len(s.moments) - 1
	if s.reads < len(s.turns) {
		at = s.turns[s.reads]
	}
	s.reads++
	return s.moments[at]
}

func (s *aStoreReadAcrossMoments) GetIdentity() (*store.IdentityState, error) {
	id := s.next().identity
	return &id, nil
}

func (s *aStoreReadAcrossMoments) GetEvents(string) ([]store.EventRecord, error) {
	return append([]store.EventRecord(nil), s.next().events...), nil
}

// signsAtEveryOrdering asks s for its signing key with every way its reads can
// fall among the moments, and gives each answer to judge.
func signsAtEveryOrdering(t *testing.T, s *CoreServer, moments []aMomentOfTheStore, judge func(turns []int, seed []byte, err error)) {
	t.Helper()
	const readsPlaced = 4 // as many as one answer makes; any beyond read the last moment
	was := s.DataStore
	view := &aStoreReadAcrossMoments{Store: was, moments: moments}
	replaceStore(t, s, view)
	defer replaceStore(t, s, was)
	var place func(turns []int)
	place = func(turns []int) {
		if len(turns) == readsPlaced {
			view.turns, view.reads = turns, 0
			seed, err := s.identitySigningSeed()
			if view.reads > readsPlaced {
				t.Fatalf("one answer made %d reads: place that many", view.reads)
			}
			judge(turns, seed, err)
			return
		}
		from := 0
		if len(turns) > 0 {
			from = turns[len(turns)-1]
		}
		for at := from; at < len(moments); at++ {
			place(append(append([]int(nil), turns...), at))
		}
	}
	place(nil)
}

// isShownARecovery has a copy record rotation, which replaces the interaction
// the copy kept at the same place, as a recovery one of its witnesses holds.
func isShownARecovery(t *testing.T, s *CoreServer, aid string, before []store.EventRecord, mineRaw []byte, mineSig string, rotationRaw []byte, rotationSigs []string) {
	t.Helper()
	var prior [][]byte
	for _, ev := range before {
		raw, _ := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		message, err := drivers.SignedMessageAsSent(raw, ev.ControllerSignatures())
		if err != nil {
			t.Fatal(err)
		}
		prior = append(prior, message)
	}
	kept, err1 := drivers.SignedMessageAsSent(mineRaw, []string{mineSig})
	rival, err2 := drivers.SignedMessageAsSent(rotationRaw, rotationSigs)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if !s.aWitnessHoldsARecovery(aid, &witnessedFork{place: len(before), prior: prior, kept: kept, rival: rival,
		witness: "BAWitnessOfTheIdentity", replaces: true}) {
		t.Fatal("the rotation was not recorded as a recovery")
	}
}

// A device takes up a log another copy rotated, twice, while something on it
// asks to sign. However the signer's reads of the record and the log fall
// among the writes of the take-ups, the device stays stopped: also where it
// carries the mark and holds no finding of the rotation. Once the identity is
// recovered on it, it signs again, and beside a rotation of its own it signs
// with the later of the keys its two reads name.
func TestASignerBesideATakeUpStaysStoppedHoweverItsReadsFall(t *testing.T) {
	w := aWitnessedOwnLog(t)
	second := w.aSecondCopy(t)
	theWitnessesAreAsked(t, w.s, func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
		events, err := second.DataStore.GetEvents(w.aid)
		if err != nil {
			return nil, err
		}
		_, beyond := throughNewestEstablishment(events[:len(held)])
		if len(beyond) != 0 {
			return nil, errors.New("the kept log is not where the other copy's was")
		}
		return ownLogForVerification(events[len(held):]), nil
	})
	before, _ := w.s.DataStore.GetEvents(w.aid)
	first := w.rotates(t, second, "")
	firstRaw, _ := base64.StdEncoding.DecodeString(first.RawBytesB64)
	mineRaw, mineSig := interacts(t, w.s, "EAnchoredByTheFirstCopy")
	isShownARecovery(t, w.s, w.aid, before, mineRaw, mineSig, firstRaw, first.ControllerSignatures())

	keeps := &aStoreThatKeepsItsMoments{Store: w.s.DataStore, t: t}
	replaceStore(t, w.s, keeps)
	_ = keeps.note(nil)
	takesUp := func(theirs store.EventRecord) {
		t.Helper()
		w.followsAgainNow()
		w.s.followARecoveryThatStands()
		kept := w.keptDigests(t, w.s)
		if kept[len(kept)-1] != digestOfKept(t, theirs.RawBytesB64) {
			t.Fatal("the rotation was not taken up, so this proves nothing")
		}
	}
	takesUp(first)
	takesUp(w.rotates(t, second, ""))
	if len(keeps.moments) != 7 { // the start, and a mark, an event and a record for each rotation
		t.Fatalf("the take-ups wrote the identity %d times, want 6", len(keeps.moments)-1)
	}

	stopped := func(turns []int, seed []byte, err error) {
		if !errors.Is(err, errRotatedElsewhere) {
			t.Errorf("reads at moments %v: the device signs with %s (%v)", turns, keyOfSeedOrNone(seed), err)
		}
	}
	signsAtEveryOrdering(t, w.s, keeps.moments, stopped)

	// Marked, with no finding here, as a device restored from an archive is:
	// from the end of the first take-up on.
	found := w.s.WatcherService
	w.s.WatcherService = nil
	signsAtEveryOrdering(t, w.s, keeps.moments[3:], stopped)
	w.s.WatcherService = found

	// The identity is recovered here, and rotated once more in the usual way.
	if _, err := w.s.rotateTheRestoredIdentity(w.aid, recovery.RotateWith{}); err != nil {
		t.Fatal(err)
	}
	keeps.moments = nil
	_ = keeps.note(nil)
	w.rotates(t, w.s, "")
	if len(keeps.moments) != 3 { // the start, the event, and the record that follows it
		t.Fatalf("the rotation wrote the identity %d times, want 2", len(keeps.moments)-1)
	}
	was, is := keeps.moments[0].identity.PublicKey, keeps.moments[2].identity.PublicKey
	signsAtEveryOrdering(t, w.s, keeps.moments, func(turns []int, seed []byte, err error) {
		want := was
		if log, record := turns[1], turns[2]; log >= 1 || record == 2 {
			want = is
		}
		if err != nil || verkeyOf(seed) != want {
			t.Errorf("reads at moments %v: the device signs with %s (%v), want %s", turns, keyOfSeedOrNone(seed), err, want)
		}
	})
}

// Which key signs where the log and the record beside it name different ones:
// the later, and none where either names no one key.
func TestTheLaterOfTheLogsAndTheRecordsKeySigns(t *testing.T) {
	_, a := aKeyNobodyHereHolds(t)
	_, b := aKeyNobodyHereHolds(t)
	_, c := aKeyNobodyHereHolds(t)
	at := func(kind, kt string, keys ...string) store.EventRecord {
		raw, err := json.Marshal(map[string]any{"t": kind, "k": keys, "kt": kt})
		if err != nil {
			t.Fatal(err)
		}
		return store.EventRecord{EventType: kind, RawBytesB64: base64.StdEncoding.EncodeToString(raw)}
	}
	log := []store.EventRecord{at("icp", "1", a), at("rot", "1", b)}
	for _, tc := range []struct {
		name     string
		log      []store.EventRecord
		recorded string
		want     string
		refused  bool
	}{
		{"no log read", nil, a, "", false},
		{"the record names the log's key", log, b, "", false},
		{"the record is behind", log, a, b, false},
		{"the record is ahead", log, c, "", false},
		{"the log names several keys that sign together", append(log[:2:2], at("rot", "2", a, c)), b, "", true},
		{"the record names no key", log, "", "", true},
		{"the log names a key of no kind made here", append(log[:2:2], at("rot", "1", "not a key")), b, "", true},
	} {
		got, err := standingHere{identity: &store.IdentityState{PublicKey: tc.recorded}, log: tc.log}.theKeyTheLogNames()
		if got != tc.want || errors.Is(err, errKeyElsewhere) != tc.refused {
			t.Errorf("%s: %q (%v), want %q, refused %v", tc.name, got, err, tc.want, tc.refused)
		}
	}
}

// An organisation's machine whose owners rotate its log to its next key signs
// on, with that key. However the signer's reads of the record and the log fall
// among the writes that take that rotation up, it signs with the key the
// owners named or not at all, never with the one their rotation retired.
func TestAMachineItsOwnersRotateSignsWithTheKeyTheyNamedOrNotAtAll(t *testing.T) {
	o := aFoundedOrganisation(t)
	m := o.m.CoreServer
	if !m.endBackground(backgroundStopWait) {
		t.Fatal("the machine's background work did not end")
	}
	id, _ := m.DataStore.GetIdentity()
	m.WatcherService = watcher.NewService(watcher.NewSQLiteStore(m.DataStore.(*store.SQLiteStore).DB()))

	root, _ := storedRootSeed(m.DataDir)
	next, err := ownKeyPathOf(id).SigningSeed(root, 1)
	clear(root)
	if err != nil {
		t.Fatal(err)
	}
	rotation := o.theOwnersRotationNaming(t, verkeyOf(next), ed25519.NewKeyFromSeed(next), true)
	theWitnessesAreAsked(t, m, func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return []map[string]interface{}{rotation}, nil
	})
	before, _ := m.DataStore.GetEvents(id.AID)
	mineRaw, mineSig := interacts(t, m, "EAnchoredByTheMachine")
	rotationRaw, _ := base64.StdEncoding.DecodeString(rotation["raw_bytes_b64"].(string))
	isShownARecovery(t, m, id.AID, before, mineRaw, mineSig, rotationRaw, rotation["cesr_signatures"].([]string))

	keeps := &aStoreThatKeepsItsMoments{Store: m.DataStore, t: t}
	replaceStore(t, m, keeps)
	_ = keeps.note(nil)
	m.followARecoveryThatStands()
	if len(keeps.moments) != 3 { // the start, the event, and the record that follows it
		t.Fatalf("the take-up wrote the identity %d times, want 2", len(keeps.moments)-1)
	}

	signed := 0
	signsAtEveryOrdering(t, m, keeps.moments, func(turns []int, seed []byte, err error) {
		switch {
		case err == nil && verkeyOf(seed) == verkeyOf(next):
			signed++
		case err == nil || !errors.Is(err, errRotatedElsewhere):
			t.Errorf("reads at moments %v: the machine signs with %s (%v), not the key its owners named, %s",
				turns, keyOfSeedOrNone(seed), err, verkeyOf(next))
		}
	})
	if signed == 0 {
		t.Fatal("the machine never signs with the key its owners named")
	}
}

// keyOfSeedOrNone is the key seed signs with, for a message.
func keyOfSeedOrNone(seed []byte) string {
	if len(seed) == 0 {
		return "no key"
	}
	return verkeyOf(seed)
}
