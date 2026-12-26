package recovery

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// aDevice is a person's device with a store of its own, on which recoveries of
// one backup stop where a test says.
type aDevice struct {
	dir     string
	store   *store.SQLiteStore
	svc     *Service
	archive string
	// last is the recovery begun last.
	last string
	// keeps is the session's file while a folder is in its place.
	keeps []byte
}

// aDeviceToRecoverOnto is a device that holds nothing, and a backup for it.
func aDeviceToRecoverOnto(t *testing.T) *aDevice {
	t.Helper()
	d := &aDevice{dir: t.TempDir(), archive: base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))}
	d.opens(t)
	return d
}

func (d *aDevice) opens(t *testing.T) {
	t.Helper()
	ds, err := store.NewSQLiteStore(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	d.store = ds
	t.Cleanup(func() { ds.Close() })
	d.starts(t)
}

// starts is the recovery service as it is after a restart: every step of a
// recovery succeeds.
func (d *aDevice) starts(t *testing.T) {
	t.Helper()
	d.svc = aServiceOnAPersonsDevice(d.dir, d.store, nil)
	d.svc.CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	d.svc.RotateRestored = d.rotates
	d.svc.RotationReceipted = func(string) (bool, string, error) { return true, "", nil }
	if _, err := d.svc.LoadSessions(); err != nil {
		t.Fatal(err)
	}
}

func (d *aDevice) rotates(aid string, _ RotateWith) (*RotationResult, error) {
	events, err := d.store.GetEvents(aid)
	if err != nil {
		return nil, err
	}
	n := len(events)
	if n == 0 {
		return nil, errors.New("there is no key log to rotate")
	}
	body := fmt.Sprintf(`{"t":"rot","p":%q,"d":"Erotated%d","s":"%d"}`, digestOf(events[n-1]), n, n)
	return &RotationResult{AID: aid, SequenceNumber: n}, d.store.SaveEvent(store.EventRecord{AID: aid, SequenceNumber: n,
		EventType: "rot", PublicKey: "DArotated", EventJSON: body})
}

func (d *aDevice) begins(t *testing.T) string {
	t.Helper()
	sess, err := d.svc.Start(StartRequest{ArchiveB64: d.archive, Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	d.last = sess.ID
	return sess.ID
}

func (d *aDevice) activates(id string) error {
	_, err := d.svc.Activate(id, ActivateRequest{Mnemonic: testMnemonic})
	return err
}

// whereARecoveryStops are the places a recovery that has begun can stop, in
// order. Each sets the device up to stop there.
var whereARecoveryStops = []struct {
	name string
	set  func(d *aDevice)
}{
	{"before it keeps what it replaces", func(d *aDevice) {
		// A file where the folder of what is kept goes, as on a full disk.
		_ = os.WriteFile(d.svc.beforeDir(d.last), nil, 0o600)
	}},
	{"before it writes", func(d *aDevice) {
		d.svc.HoldTheLists = func() func() { panic("stopped") }
	}},
	{"after the seed", func(d *aDevice) {
		d.svc.TheRootSeedChanged = func() { panic("stopped") }
	}},
	{"in its import, the identity recorded", func(d *aDevice) {
		// From the seed on, nothing is written to its session.
		d.svc.TheRootSeedChanged = func() {
			path := filepath.Join(d.svc.sessionsDir(), d.last+".json")
			d.keeps, _ = os.ReadFile(path)
			_ = os.Remove(path)
			_ = os.Mkdir(path, 0o700)
		}
	}},
	{"before its rotation", func(d *aDevice) {
		d.svc.RotateRestored = func(string, RotateWith) (*RotationResult, error) { return nil, errors.New("stopped") }
	}},
	{"after its rotation, not recorded", func(d *aDevice) {
		d.svc.RotateRestored = func(aid string, with RotateWith) (*RotationResult, error) {
			if _, err := d.rotates(aid, with); err != nil {
				return nil, err
			}
			return nil, errors.New("stopped")
		}
	}},
	{"waiting for its receipts", func(d *aDevice) {
		d.svc.RotationReceipted = func(string) (bool, string, error) { return false, "not yet", nil }
	}},
}

// afterItsSeed and beforeItsRotation are the places of whereARecoveryStops where
// only the root seed is stored, and where the identity is restored and its
// rotation not made.
const (
	afterItsSeed      = 2
	beforeItsRotation = 4
)

// stopsAt begins a recovery that stops at the place at, and answers its
// session.
func (d *aDevice) stopsAt(t *testing.T, at int) string {
	t.Helper()
	d.starts(t)
	id := d.begins(t)
	whereARecoveryStops[at].set(d)
	func() {
		defer func() { _ = recover() }()
		if d.activates(id) == nil {
			t.Fatalf("the recovery did not stop %s", whereARecoveryStops[at].name)
		}
	}()
	if info, err := os.Stat(d.svc.beforeDir(id)); err == nil && !info.IsDir() {
		if err := os.Remove(d.svc.beforeDir(id)); err != nil {
			t.Fatal(err)
		}
	}
	if d.keeps != nil {
		path := filepath.Join(d.svc.sessionsDir(), id+".json")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, d.keeps, 0o600); err != nil {
			t.Fatal(err)
		}
		d.keeps = nil
	}
	return id
}

// saves leaves the session id on disk as it is, or as an earlier version saved
// it where earlier says.
func (d *aDevice) saves(t *testing.T, id string, earlier bool) {
	t.Helper()
	if !earlier {
		return
	}
	path := filepath.Join(d.dir, "recovery_sessions", id+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p persistedSession
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p.Wrote = nil
	raw, _ = json.Marshal(p)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// aside keeps the session id off the disk while do runs, as where another
// recovery ran without knowing of it.
func (d *aDevice) aside(t *testing.T, id string, do func()) {
	t.Helper()
	from, to := filepath.Join(d.dir, "recovery_sessions"), t.TempDir()
	move := func(from, to string) {
		for _, name := range []string{id + ".json", id + ".before"} {
			if err := os.Rename(filepath.Join(from, name), filepath.Join(to, name)); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
	}
	move(from, to)
	do()
	if err := os.MkdirAll(from, 0o700); err != nil {
		t.Fatal(err)
	}
	move(to, from)
}

// aCopy is the device as it is now, in a data directory of its own.
func (d *aDevice) aCopy(t *testing.T) *aDevice {
	t.Helper()
	c := &aDevice{dir: filepath.Join(t.TempDir(), "data"), archive: d.archive}
	if err := os.CopyFS(c.dir, os.DirFS(d.dir)); err != nil {
		t.Fatal(err)
	}
	c.opens(t)
	return c
}

// isLeftWhole fails where, with no recovery left, the device holds an identity
// whose recovery rotation was never made.
func (d *aDevice) isLeftWhole(t *testing.T, how string) {
	t.Helper()
	id, err := d.store.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if id == nil {
		return
	}
	events, err := d.store.GetEvents(id.AID)
	if err != nil || len(events) < 2 {
		t.Errorf("%s: the identity is live without its recovery rotation (%v)", how, err)
	}
	if _, err := secureenclave.LoadRootSeed(d.dir); err != nil {
		t.Errorf("%s: the identity is live without its root seed: %v", how, err)
	}
}

// theWaysOut are the three things a person can ask of a recovery that has
// begun.
var theWaysOut = map[string]func(d *aDevice, id string) error{
	"activate": func(d *aDevice, id string) error { return d.activates(id) },
	"abandon":  func(d *aDevice, id string) error { return d.svc.Abandon(id) },
	"cancel":   func(d *aDevice, id string) error { _, err := d.svc.EndBegun(id); return err },
}

// endsAll asks each recovery held, in turn, for the ways out in the order
// given, until none is held, and fails where all refuse every one.
func (d *aDevice) endsAll(t *testing.T, how string, order []string, ids ...string) {
	t.Helper()
	for len(d.svc.InProgress()) > 0 {
		ended, said := false, ""
		for _, id := range ids {
			if _, err := d.svc.GetSession(id); err != nil {
				continue
			}
			for _, way := range order {
				err := theWaysOut[way](d, id)
				if err == nil {
					ended = true
					break
				}
				said += fmt.Sprintf("\n  %s: %v", way, err)
			}
			if ended {
				break
			}
		}
		if !ended {
			t.Errorf("%s: no recovery held can be finished, abandoned or cancelled:%s", how, said)
			return
		}
	}
	d.isLeftWhole(t, how)
	left, err := os.ReadDir(filepath.Join(d.dir, "recovery_sessions"))
	if err != nil || len(left) != 0 {
		t.Errorf("%s: left of the recoveries: %v (%v)", how, left, err)
	}
}

// Two recoveries that have begun, stopped at any two places and saved by this
// version or an earlier one, never keep each other from ending: whichever is
// asked first, and whatever is asked of it first, both end, and no identity is
// left live without its recovery rotation or its root seed.
func TestTwoRecoveriesThatHaveBegunBothEnd(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for first := range whereARecoveryStops {
		for second := range whereARecoveryStops {
			for _, earlier := range []bool{false, true} {
				name := fmt.Sprintf("%s, and %s, saved by an earlier version %t",
					whereARecoveryStops[first].name, whereARecoveryStops[second].name, earlier)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					d := &aDevice{dir: t.TempDir(), archive: archive}
					d.opens(t)
					a := d.stopsAt(t, first)
					b := ""
					d.aside(t, a, func() { b = d.stopsAt(t, second) })
					d.saves(t, a, earlier)
					d.saves(t, b, earlier)
					d.store.Close()
					// Each of the three is asked for first, and each recovery is
					// asked first; which goes with which differs by version.
					for n, order := range [][]string{{"abandon", "cancel", "activate"}, {"cancel", "abandon", "activate"},
						{"activate", "abandon", "cancel"}} {
						ids, asked := []string{a, b}, "the earlier"
						if (n%2 == 0) == earlier {
							ids, asked = []string{b, a}, "the later"
						}
						c := d.aCopy(t)
						if held := len(c.svc.InProgress()); held != 2 {
							t.Fatalf("%d recoveries are held", held)
						}
						c.endsAll(t, fmt.Sprintf("%s first, of %s first", order[0], asked), order, ids...)
						c.store.Close()
					}
				})
			}
		}
	}
}

// One recovery, stopped anywhere before its rotation is made, is abandoned and
// leaves nothing, also where it was gone on with and stopped again. Saved by an
// earlier version with its root seed stored and its import not recorded, it is
// first gone on with: the words then show what its archive held.
func TestARecoveryThatHasBegunIsAbandonedUntilItsRotationIsMade(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for at, stop := range whereARecoveryStops {
		for n := 0; n < 4; n++ {
			again, earlier := n&1 != 0, n&2 != 0
			if again && at > beforeItsRotation {
				continue // it finishes
			}
			t.Run(fmt.Sprintf("%s, gone on with %t, saved by an earlier version %t", stop.name, again, earlier), func(t *testing.T) {
				t.Parallel()
				d := &aDevice{dir: t.TempDir(), archive: archive}
				d.opens(t)
				id := d.stopsAt(t, at)
				d.saves(t, id, earlier)
				d.starts(t)
				if again {
					whereARecoveryStops[beforeItsRotation].set(d)
					if err := d.activates(id); err == nil {
						t.Fatal("it did not stop again")
					}
					d.starts(t)
				}
				onlyTheSeed := at == afterItsSeed
				if at > beforeItsRotation || ((onlyTheSeed || at == beforeItsRotation-1) && earlier && !again) {
					if err := d.svc.Abandon(id); err == nil {
						t.Error("abandoned")
					}
					if onlyTheSeed {
						// Nothing it wrote is live, so it may be ended as it is.
						if _, err := d.svc.EndBegun(id); err != nil {
							t.Errorf("not cancelled: %v", err)
						}
						return
					}
					if _, err := d.svc.EndBegun(id); err == nil {
						t.Error("cancelled")
					}
					if err := d.activates(id); err != nil {
						t.Errorf("not finished: %v", err)
					}
					d.isLeftWhole(t, "finished")
					return
				}
				if err := d.svc.Abandon(id); err != nil {
					t.Fatalf("it is not abandoned: %v", err)
				}
				d.holdsNothing(t)
			})
		}
	}
}

// A recovery whose identity and root seed are no longer on the device, wherever
// it stopped, still ends.
func TestARecoveryWhoseIdentityWasTakenEnds(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for at, stop := range whereARecoveryStops {
		for _, earlier := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, saved by an earlier version %t", stop.name, earlier), func(t *testing.T) {
				t.Parallel()
				d := &aDevice{dir: t.TempDir(), archive: archive}
				d.opens(t)
				id := d.stopsAt(t, at)
				d.saves(t, id, earlier)
				if kept := filepath.Join(d.svc.beforeDir(id), "identity.db"); at > 0 {
					if err := d.store.PutBack(kept); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove(filepath.Join(d.dir, "secureenclave", "root_seed.key")); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				d.starts(t)
				d.endsAll(t, "with nothing held", []string{"cancel", "abandon"}, id)
			})
		}
	}
}

// A root seed handed over before a recovery begins stays when the recovery is
// abandoned.
func TestARootSeedHandedOverBeforeStays(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	payload, err := RestoreFromArchive(mustDecode(t, d.archive), OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	seed := append([]byte{}, payload.rootSeed()...)
	if _, err := secureenclave.StoreIdentityRootSeed(d.dir, seed); err != nil {
		t.Fatal(err)
	}
	id := d.stopsAt(t, beforeItsRotation)
	d.starts(t)
	if err := d.svc.Abandon(id); err != nil {
		t.Fatalf("not abandoned: %v", err)
	}
	if held, _ := d.store.GetIdentity(); held != nil {
		t.Error("the identity is still here")
	}
	if now, err := secureenclave.LoadRootSeed(d.dir); err != nil || seedMark(now) != seedMark(seed) {
		t.Errorf("the root seed is gone or another: %v", err)
	}
}

// While a recovery whose rotation is made waits for its receipts, the same
// identity may be recovered again from a backup, and its key log stays.
func TestAnotherRecoveryBeginsWhereARotationIsMade(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	waits := d.stopsAt(t, len(whereARecoveryStops)-1)
	d.starts(t)
	held, _ := d.store.GetIdentity()
	before, _ := d.store.GetEvents(held.AID)
	if err := d.activates(d.begins(t)); err != nil {
		t.Fatalf("another recovery: %v", err)
	}
	after, _ := d.store.GetEvents(held.AID)
	if len(after) != len(before)+1 || digestOf(after[len(before)-1]) != digestOf(before[len(before)-1]) {
		t.Errorf("the key log was %d events and is %d", len(before), len(after))
	}
	if _, err := d.svc.GetSession(waits); err == nil {
		t.Error("the one that waited is still held")
	}
}

// What the witnesses give beyond a backup is this restore's own: it is not
// cancelled for a rotation that came with it, and can be abandoned. A rotation
// made here while they are asked is not, whatever they answer. Where taking the
// events fails or stops part way, nobody can tell whose they are: it is neither
// abandoned nor cancelled, and it finishes.
func TestWhatIsTakenFromTheWitnessesIsItsOwn(t *testing.T) {
	for _, tc := range []struct {
		name            string
		given, here     int
		killed, failing bool
		ends            bool
		at              int // what is made here takes the place of theirs, 1 the last
	}{
		{"they give one", 1, 0, false, false, true, 0},
		{"they give two", 2, 0, false, false, true, 0},
		{"they give none", 0, 0, false, false, true, 0},
		{"they give one, and one is made here", 1, 1, false, false, false, 0},
		{"they give none, and one is made here", 0, 1, false, false, false, 0},
		{"they are silent, and one is made here", 0, 1, false, true, false, 0},
		{"they are silent", 0, 0, false, true, true, 0},
		{"a step fails after one is taken", 1, 0, false, true, false, 0},
		{"they give one, and one made here takes its place", 1, 0, false, false, false, 1},
		{"they give two, and one made here takes the first's place", 2, 0, false, false, false, 2},
		{"the program stops after one is taken", 1, 0, true, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := aDeviceToRecoverOnto(t)
			d.starts(t)
			id := d.begins(t)
			if !tc.failing && !tc.killed {
				whereARecoveryStops[beforeItsRotation].set(d)
			}
			d.svc.AdoptWitnessedLog = func(aid string) (*BeyondBackup, error) {
				rotates := func(n int) {
					for range n {
						if _, err := d.rotates(aid, RotateWith{}); err != nil {
							t.Error(err)
						}
					}
				}
				rotates(tc.given)
				events, err := d.store.GetEvents(aid)
				if err != nil || len(events) == 0 {
					t.Error(events, err)
				}
				rotates(tc.here)
				if tc.at > 0 {
					ev := events[len(events)-tc.at]
					ev.EventJSON = strings.Replace(ev.EventJSON, `"d":"`, `"d":"Ehere`, 1)
					if err := d.store.SaveEvent(ev); err != nil {
						t.Error(err)
					}
				}
				switch {
				case tc.killed:
					panic("stopped")
				case tc.failing:
					return nil, errors.New("the record could not be moved")
				case tc.given == 0:
					return nil, nil
				}
				return &BeyondBackup{Events: tc.given, WitnessedTip: events[len(events)-1].SequenceNumber,
					Last: digestOf(events[len(events)-1])}, nil
			}
			func() {
				defer func() { _ = recover() }()
				if d.activates(id) == nil {
					t.Fatal("it did not stop")
				}
			}()
			d.starts(t)
			if tc.ends {
				if _, err := d.svc.EndBegun(id); err == nil {
					t.Fatal("cancelled, which leaves the identity live without its recovery rotation")
				}
				if err := d.svc.Abandon(id); err != nil {
					t.Errorf("not abandoned: %v", err)
				}
				return
			}
			if d.svc.Abandon(id) == nil {
				t.Error("abandoned, with a rotation not shown to be its own")
			}
			if held, _ := d.store.GetIdentity(); held == nil {
				t.Fatal("the identity is gone")
			}
			// Its witnesses can never be found: no step is named that is
			// refused then.
			if _, err := d.svc.EndBegun(id); err != nil {
				d.svc.AdoptWitnessedLog = func(string) (*BeyondBackup, error) {
					return nil, &ErrRestoreCannotFinish{WaitingForWitnesses{For: "history", Reason: "too few can be found"}}
				}
				var waits *ErrWaitingForWitnesses
				if err := d.activates(id); !errors.As(err, &waits) {
					t.Errorf("not told to wait, or to reset: %v", err)
				}
			} else {
				return // cancelled, for the rotation made since
			}
			d.starts(t)
			d.svc.AdoptWitnessedLog = func(string) (*BeyondBackup, error) { return nil, nil }
			if err := d.activates(id); err != nil {
				t.Fatalf("not finished: %v", err)
			}
			d.isLeftWhole(t, "finished")
		})
	}
}

// Where its witnesses can never be found, a recovery is told the step that is
// open, wherever it stopped, and never one that is then refused.
func TestARecoveryThatCannotFinishIsToldWhatIsOpen(t *testing.T) {
	const abandonIt = "Abandon it on this device"
	for _, tc := range []struct {
		at               int
		inPlace, rotated bool // over the identity held; rotated here since
		open             string
	}{
		{1, false, false, "abandon"}, {2, false, false, "abandon"}, {3, false, false, "abandon"},
		{beforeItsRotation, false, false, "abandon"},
		{3, false, true, "cancel"},
		// A rotation from where its own was to be made counts as its own.
		{beforeItsRotation, false, true, "wait"}, {beforeItsRotation, true, true, "wait"},
		{0, true, false, "cancel"}, {1, true, false, "wait"}, {3, true, false, "wait"},
		{beforeItsRotation, true, false, "wait"},
		{1, true, true, "cancel"},
	} {
		name := fmt.Sprintf("%s, in place %t, rotated since %t", whereARecoveryStops[tc.at].name, tc.inPlace, tc.rotated)
		t.Run(name, func(t *testing.T) {
			d := aDeviceToRecoverOnto(t)
			if tc.inPlace {
				if err := d.activates(d.begins(t)); err != nil {
					t.Fatal(err)
				}
			}
			id := d.stopsAt(t, tc.at)
			d.starts(t)
			if tc.rotated {
				held, err := d.store.GetIdentity()
				if err != nil || held == nil {
					t.Fatal(held, err)
				}
				if _, err := d.rotates(held.AID, RotateWith{}); err != nil {
					t.Fatal(err)
				}
			}
			never := &ErrRestoreCannotFinish{WaitingForWitnesses{For: "history", Reason: abandonIt}}
			d.svc.CheckWitnessedLog = func(WitnessCheck) (*BeyondBackup, string, error) { return nil, "", never }
			d.svc.AdoptWitnessedLog = func(string) (*BeyondBackup, error) { return nil, never }
			err := d.activates(id)
			if err == nil {
				t.Fatal("it finished without its witnesses")
			}
			var waits *ErrWaitingForWitnesses
			told := "wait"
			if !errors.As(err, &waits) {
				told = map[bool]string{true: "abandon", false: "cancel"}[strings.Contains(err.Error(), abandonIt)]
			}
			// The cancel first: it changes nothing where it is refused.
			open := "wait"
			if _, cancelled := d.svc.EndBegun(id); cancelled == nil {
				open = "cancel"
			} else if d.svc.Abandon(id) == nil {
				open = "abandon"
			}
			// One that wrote nothing is ended by either.
			if told != tc.open || (open != told && tc.at > 1) {
				t.Errorf("told to %s, and what is open is to %s: %v", told, open, err)
			}
		})
	}
	// One whose put-back was cut off is finished by an abandon and by nothing
	// else, and everything asked of it or of another beside it says so.
	for _, tc := range []struct {
		at      int
		cut     string
		besides bool
	}{
		{1, "before it takes anything", false}, {afterItsSeed, "before it takes anything", false},
		{3, "before it takes anything", false}, {beforeItsRotation, "before it takes anything", false},
		{3, "after the files", false}, {beforeItsRotation, "after the files", false},
		{beforeItsRotation, "before it takes anything", true}, {beforeItsRotation, "after the files", true},
	} {
		for _, restarted := range []bool{false, true} {
			t.Run(fmt.Sprintf("its put-back cut off %s, stopped %s, another beside it %t, restarted %t", tc.cut,
				whereARecoveryStops[tc.at].name, tc.besides, restarted), func(t *testing.T) {
				d := aDeviceToRecoverOnto(t)
				id, other := d.stopsAt(t, tc.at), ""
				if tc.besides {
					// Two that have begun, as an earlier version left them.
					d.aside(t, id, func() { other = d.stopsAt(t, tc.at) })
					d.saves(t, id, true)
					d.saves(t, other, true)
				}
				d.starts(t)
				d.isCutOffInItsPutBack(t, id, tc.cut == "after the files")
				if restarted {
					d.starts(t)
				}
				rec := d.svc.sessions[id]
				if rec.Session.PuttingBack == "" {
					t.Fatal("its put-back is not written down")
				}
				saysSo := func(asked string, err error) {
					t.Helper()
					if err == nil || !strings.Contains(err.Error(), abandonItAgain) {
						t.Errorf("%s: not told to abandon it again: %v", asked, err)
					}
				}
				saysSo("activated", d.activates(id))
				_, err := d.svc.EndBegun(id)
				saysSo("cancelled", err)
				_, err = d.svc.Start(StartRequest{ArchiveB64: d.archive, Mnemonic: testMnemonic})
				saysSo("another started", err)
				if helps := d.svc.whatHelpsInstead(rec); !strings.Contains(helps, "Abandon it again") {
					t.Errorf("what helps instead: %s", helps)
				}
				never := &ErrRestoreCannotFinish{WaitingForWitnesses{For: "history", Reason: abandonIt}}
				if err := d.svc.waitsWhereItMayNotBeAbandoned(rec, never); err != error(never) {
					t.Errorf("told to wait for its witnesses: %v", err)
				}
				if tc.besides {
					saysSo("the other activated", d.activates(other))
					saysSo("the other abandoned", d.svc.Abandon(other))
				}
				if err := d.svc.Abandon(id); err != nil {
					t.Fatalf("not finished: %v", err)
				}
				if tc.besides {
					d.endsAll(t, "the other", []string{"abandon", "cancel", "activate"}, other)
				}
				d.holdsNothing(t)
			})
		}
	}
}

// isCutOffInItsPutBack abandons id and stops the put-back: before it takes
// anything away, or with the files back and the identity database not.
func (d *aDevice) isCutOffInItsPutBack(t *testing.T, id string, afterTheFiles bool) {
	t.Helper()
	if afterTheFiles {
		if _, err := d.store.DB().Exec(`CREATE TRIGGER stops BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
			t.Fatal(err)
		}
		if err := d.svc.Abandon(id); err == nil {
			t.Fatal("the put-back did not stop")
		}
		if _, err := d.store.DB().Exec(`DROP TRIGGER stops`); err != nil {
			t.Fatal(err)
		}
		if _, err := secureenclave.LoadRootSeed(d.dir); !errors.Is(err, secureenclave.ErrNoRootSeed) {
			t.Fatalf("no file was put back, so this proves nothing: %v", err)
		}
		return
	}
	d.svc.HoldTheLists = func() func() { panic("stopped") }
	defer func() {
		if recover() == nil {
			t.Fatal("the put-back did not stop")
		}
		d.svc.HoldTheLists = nil
	}()
	_ = d.svc.Abandon(id)
}

// A recovery that stopped while it asked its witnesses takes nothing written
// after the stop for theirs: not another recovery's rotation and not one made on
// the device, also where its session could not be read or written at one start.
// It finishes once its witnesses answer.
func TestWhatFollowsAStopIsNotTakenForTheWitnesses(t *testing.T) {
	silent := func(string) (*BeyondBackup, error) {
		return nil, &ErrWaitingForWitnesses{WaitingForWitnesses{For: "history", Reason: "none answers"}}
	}
	// closed takes the rights off path while do runs.
	closed := func(t *testing.T, path string, to, back os.FileMode, do func()) {
		if err := os.Chmod(path, to); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(path, back)
		do()
	}
	for _, stop := range []string{"killed", "killed, its file unreadable at one start",
		"killed, nothing writable at one start", "killed, no new start", "a write fails, not killed"} {
		for _, another := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, another recovery %t", stop, another), func(t *testing.T) {
				if runtime.GOOS == "windows" || os.Geteuid() == 0 {
					t.Skip("rights on a folder do not hold here")
				}
				d := aDeviceToRecoverOnto(t)
				a, b := d.stopsAt(t, 3), ""
				if another {
					// Two that have begun, as an earlier version left them.
					d.aside(t, a, func() { b = d.stopsAt(t, 4) })
					d.saves(t, a, true)
					d.saves(t, b, true)
				}
				d.starts(t)
				dir := d.svc.sessionsDir()
				d.svc.AdoptWitnessedLog = func(aid string) (*BeyondBackup, error) {
					if stop == "a write fails, not killed" {
						if err := os.Chmod(dir, 0o500); err != nil {
							t.Error(err)
						}
						return silent(aid)
					}
					panic("stopped")
				}
				func() {
					defer func() { _ = recover() }()
					if d.activates(a) == nil {
						t.Error("it did not stop")
					}
				}()
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				switch stop {
				case "killed":
					d.starts(t)
				case "killed, its file unreadable at one start":
					closed(t, filepath.Join(dir, a+".json"), 0, 0o600, func() { d.starts(t) })
					if d.svc.sessions[a] != nil {
						t.Fatal("its file was read")
					}
				case "killed, nothing writable at one start":
					closed(t, dir, 0o500, 0o700, func() { d.starts(t) })
				}
				if another {
					d.svc.AdoptWitnessedLog = nil
					d.svc.RotationReceipted = func(string) (bool, string, error) { return false, "not yet", nil }
					if d.activates(b) == nil {
						t.Fatal("the other recovery did not wait for its receipts")
					}
				} else {
					held, err := d.store.GetIdentity()
					if err != nil || held == nil {
						t.Fatal(held, err)
					}
					if _, err := d.rotates(held.AID, RotateWith{}); err != nil {
						t.Fatal(err)
					}
				}
				for _, then := range []string{"at the next start", "after it was gone on with"} {
					if then == "at the next start" {
						d.starts(t)
					} else {
						d.svc.AdoptWitnessedLog = silent
						if d.activates(a) == nil {
							t.Fatal("it went on without its witnesses")
						}
					}
					if err := d.svc.Abandon(a); err == nil {
						t.Errorf("%s: the rotation made after the stop was put back", then)
					}
					if held, _ := d.store.GetIdentity(); held == nil {
						t.Fatalf("%s: the identity is gone", then)
					}
				}
				d.svc.AdoptWitnessedLog = func(string) (*BeyondBackup, error) { return nil, nil }
				d.svc.RotationReceipted = nil
				if err := d.activates(a); err != nil {
					t.Fatalf("not finished once its witnesses answer: %v", err)
				}
				d.isLeftWhole(t, stop)
			})
		}
	}
}

// Going on with an earlier recovery takes nothing of a later one that is live
// for its own, wherever each stopped, and changes nothing of what is live but
// for a rotation.
func TestAnEarlierRecoveryGoneOnWithNeverTakesALaterOneAway(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for at, stop := range whereARecoveryStops {
		if at == 0 {
			continue // it wrote nothing, so abandoning it only ends it
		}
		for _, earlier := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, saved by an earlier version %t", stop.name, earlier), func(t *testing.T) {
				t.Parallel()
				d := &aDevice{dir: t.TempDir(), archive: archive}
				d.opens(t)
				a := d.stopsAt(t, at)
				d.aside(t, a, func() {
					d.starts(t)
					if err := d.activates(d.begins(t)); err != nil {
						t.Fatal(err)
					}
				})
				d.saves(t, a, earlier)
				live, _ := d.store.GetIdentity()
				live.EventCount = 99
				if err := d.store.SaveIdentity(*live); err != nil {
					t.Fatal(err)
				}
				d.starts(t)
				if err := d.svc.Abandon(a); err == nil {
					t.Fatal("the earlier recovery was put back")
				}
				whereARecoveryStops[beforeItsRotation].set(d)
				_ = d.activates(a)
				d.starts(t)
				if len(d.svc.InProgress()) == 1 {
					if err := d.svc.Abandon(a); err == nil {
						t.Fatal("gone on with, the earlier recovery was put back")
					}
					if err := d.activates(a); err != nil {
						t.Errorf("it is not finished: %v", err)
					}
				}
				if now, _ := d.store.GetIdentity(); now == nil || now.EventCount != 99 {
					t.Errorf("the live identity was written over: %+v", now)
				}
				d.isLeftWhole(t, "at the end")
			})
		}
	}
}

// Where the key is held by the front end that signs for the identity, a recovery
// finishes with no rotation, so a session saved by an earlier version is not
// put back by its key log alone.
func TestAKeyHeldElsewhereShowsNothingOfAnEarlierSession(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	a := d.stopsAt(t, beforeItsRotation)
	d.aside(t, a, func() {
		d.starts(t)
		d.svc.RotateRestored = func(string, RotateWith) (*RotationResult, error) { return nil, ErrKeyHeldElsewhere }
		if err := d.activates(d.begins(t)); err != nil {
			t.Fatal(err)
		}
	})
	d.saves(t, a, true)
	d.starts(t)
	d.svc.KeyIsElsewhere = func() bool { return true }
	d.svc.RotateRestored = func(string, RotateWith) (*RotationResult, error) { return nil, ErrKeyHeldElsewhere }
	if err := d.svc.Abandon(a); err == nil {
		t.Fatal("put back over a live identity")
	}
	if err := d.activates(a); err != nil {
		t.Fatalf("not finished: %v", err)
	}
}

// A recovery that finishes ends those that were not read when this Identity
// Agent started, on disk too.
func TestARecoveryThatFinishesEndsThoseThatWereNotRead(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	unread := filepath.Join(d.dir, "recovery_sessions", "00000000-0000-4000-8000-000000000001")
	if err := os.MkdirAll(unread+".before", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unread+".json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.activates(d.begins(t)); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(filepath.Dir(unread)); len(left) != 0 {
		t.Errorf("left beside a finished recovery: %v", left)
	}
}

// Whatever the witnesses answer, a recovery stopped anywhere before its
// rotation, saved by either version, is abandoned once it was asked to go on,
// and leaves nothing. One whose rotation is made finishes once they answer.
func TestARecoveryIsAbandonedWhateverItsWitnessesAnswer(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString(buildTestArchive(t, testMnemonic, nil))
	for name, says := range map[string]error{
		"they refuse":       &ErrKeysMovedSinceBackup{At: 1},
		"they are silent":   &ErrWaitingForWitnesses{WaitingForWitnesses{For: "history", Reason: "none answers"}},
		"none can be found": &ErrRestoreCannotFinish{},
	} {
		for at, stop := range whereARecoveryStops {
			for _, earlier := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, %s, saved by an earlier version %t", name, stop.name, earlier), func(t *testing.T) {
					t.Parallel()
					d := &aDevice{dir: t.TempDir(), archive: archive}
					d.opens(t)
					id := d.stopsAt(t, at)
					d.saves(t, id, earlier)
					d.starts(t)
					d.svc.CheckWitnessedLog = func(WitnessCheck) (*BeyondBackup, string, error) { return nil, "", says }
					d.svc.AdoptWitnessedLog = func(string) (*BeyondBackup, error) { return nil, says }
					d.svc.RotationReceipted = func(string) (bool, string, error) { return false, "none answers", nil }
					if d.activates(id) == nil {
						t.Fatal("it finished without its witnesses")
					}
					d.svc.CheckWitnessedLog, d.svc.AdoptWitnessedLog = nil, nil
					if at > beforeItsRotation {
						d.starts(t)
						d.endsAll(t, "once they answer", []string{"abandon", "cancel", "activate"}, id)
						return
					}
					if err := d.svc.Abandon(id); err != nil {
						t.Fatalf("not abandoned: %v", err)
					}
					d.holdsNothing(t)
				})
			}
		}
	}
}

// holdsNothing fails where the device holds an identity or a root seed, or
// takes no other recovery.
func (d *aDevice) holdsNothing(t *testing.T) {
	t.Helper()
	if held, err := d.store.GetIdentity(); err != nil || held != nil {
		t.Errorf("the identity is still here (%v)", err)
	}
	if _, err := secureenclave.LoadRootSeed(d.dir); !errors.Is(err, secureenclave.ErrNoRootSeed) {
		t.Errorf("the root seed is still here: %v", err)
	}
	if err := d.svc.AnotherIsUnderWay(""); err != nil {
		t.Errorf("the device takes nothing else: %v", err)
	}
}

// aLaterOneFinishes has another recovery finish while the session id is not
// known, and leaves id as an earlier version saved it.
func (d *aDevice) aLaterOneFinishes(t *testing.T, id string) {
	t.Helper()
	d.aside(t, id, func() {
		d.starts(t)
		if err := d.activates(d.begins(t)); err != nil {
			t.Fatal(err)
		}
	})
	d.saves(t, id, true)
	d.starts(t)
}

// An import that stopped is not done again over an identity a later recovery
// brought to life, whether or not the device held that identity before, and the
// person is told.
func TestAnImportIsNotDoneAgainOverALaterRecovery(t *testing.T) {
	for _, heldBefore := range []bool{false, true} {
		t.Run(fmt.Sprintf("the identity was here before %t", heldBefore), func(t *testing.T) {
			d := aDeviceToRecoverOnto(t)
			if heldBefore {
				if err := d.activates(d.begins(t)); err != nil {
					t.Fatal(err)
				}
			}
			id := d.stopsAt(t, beforeItsRotation-1)
			d.aLaterOneFinishes(t, id)
			d.svc.HoldTheLists = func() func() { t.Error("the archive was imported again"); return func() {} }
			sess, err := d.svc.Activate(id, ActivateRequest{Mnemonic: testMnemonic})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(sess.Warnings, " "), "not restored over it again") {
				t.Errorf("the person is told %q", sess.Warnings)
			}
		})
	}
}

// Gone on with and stopped again, a recovery saved by an earlier version, which
// names no event its rotation follows, still does not take a later one away.
func TestASessionThatNamesNoTipTakesNothingAway(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, beforeItsRotation)
	d.aLaterOneFinishes(t, id)
	d.svc.sessions[id].Session.RotateFrom = ""
	whereARecoveryStops[beforeItsRotation].set(d)
	if d.activates(id) == nil {
		t.Fatal("it did not stop")
	}
	d.starts(t)
	if err := d.svc.Abandon(id); err == nil {
		t.Error("abandoned")
	}
	if held, _ := d.store.GetIdentity(); held == nil {
		t.Error("the live identity is gone")
	}
}

// A recovery that can be put back is not cancelled, which would leave its root
// seed here.
func TestARecoveryWithOnlyItsSeedStoredIsNotCancelled(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, afterItsSeed)
	d.starts(t)
	if _, err := d.svc.EndBegun(id); err == nil || !strings.Contains(err.Error(), "abandon it") {
		t.Errorf("a cancel answers %v", err)
	}
}

// Where a root seed stays, the person is told: before a cancel, what takes it
// away, and after it, that it is here.
func TestARootSeedThatStaysIsSaid(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, afterItsSeed)
	d.saves(t, id, true)
	d.starts(t)
	err := d.svc.Abandon(id)
	if err == nil {
		t.Fatal("abandoned")
	}
	again, cancel := strings.Index(err.Error(), "Activate it again with its words"), strings.Index(err.Error(), "Or cancel it")
	if again < 0 || cancel < again {
		t.Errorf("it says %q", err)
	}
	sess, err := d.svc.EndBegun(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(sess.Warnings, " "), "A root seed stays on this device") {
		t.Errorf("the cancel says %q", sess.Warnings)
	}
}

// A root seed that cannot be read now is not guessed at: nothing is put back, and
// the person asks again. One that is damaged is no root seed any more, so the
// recovery is abandoned like any other.
func TestARootSeedThatCannotBeReadSaysWhatHelps(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, beforeItsRotation)
	at := filepath.Join(d.dir, "secureenclave", "root_seed.key")
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := os.Chmod(at, 0); err != nil {
			t.Fatal(err)
		}
		d.starts(t)
		for _, way := range []string{"abandon", "cancel"} {
			if err := theWaysOut[way](d, id); err == nil || !strings.HasSuffix(err.Error(), "Ask again") || strings.Contains(err.Error(), "reset") {
				t.Errorf("%s: %v", way, err)
			}
		}
		if err := os.Chmod(at, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(at, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.starts(t)
	if err := d.svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	if held, err := d.store.GetIdentity(); err != nil || held != nil || secureenclave.ARootSeedIsStored(d.dir) {
		t.Errorf("not as it was before the recovery: %+v, %v", held, err)
	}
}

// A recovery whose rotation is made and whose identity is no longer here says at
// once what ends it.
func TestAMadeRotationWithoutItsIdentitySaysCancel(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, len(whereARecoveryStops)-1)
	if err := d.store.PutBack(filepath.Join(d.svc.beforeDir(id), "identity.db")); err != nil {
		t.Fatal(err)
	}
	d.starts(t)
	if err := d.svc.Abandon(id); err == nil || !strings.Contains(err.Error(), "Cancel it") {
		t.Errorf("it says %v", err)
	}
	if _, err := d.svc.EndBegun(id); err != nil {
		t.Errorf("not cancelled: %v", err)
	}
}

func mustDecode(t *testing.T, b64 string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A change of the identity's keys and a put-back are one at a time: whichever
// comes first, the other is refused and nothing of the first is lost.
func TestAKeyChangeAndAPutBackAreOneAtATime(t *testing.T) {
	d := aDeviceToRecoverOnto(t)
	id := d.stopsAt(t, beforeItsRotation)
	d.starts(t)
	rotates := func() error {
		return d.svc.KeepAKeyChange(func() error {
			_, err := d.rotates(d.svc.sessions[id].Session.IdentityAID, RotateWith{})
			return err
		})
	}
	refused := func(when string, running bool, err error) {
		t.Helper()
		var underWay *ErrAnotherRecoveryIsUnderWay
		if !errors.As(err, &underWay) || underWay.Running != running || underWay.PuttingBack == running {
			t.Errorf("%s: a key change is not refused: %v", when, err)
		}
	}
	// While a key change is recorded, nothing is put back.
	if err := d.svc.KeepAKeyChange(func() error {
		var cannot *ErrCannotAbandon
		if err := d.svc.Abandon(id); !errors.As(err, &cannot) {
			t.Errorf("abandoned while a key change is recorded: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if d.svc.sessions[id].Session.PuttingBack != "" {
		t.Error("a refused put-back is written down as begun")
	}
	c := d.aCopy(t)
	// While it is put back, and while its put-back is not finished, no key
	// change is recorded.
	d.svc.HoldTheLists = func() func() {
		refused("while it is put back", true, rotates())
		panic("stopped")
	}
	func() {
		defer func() { _ = recover() }()
		_ = d.svc.Abandon(id)
	}()
	d.svc.HoldTheLists = nil
	refused("its put-back not finished", false, rotates())
	if err := d.svc.Abandon(id); err != nil {
		t.Fatal(err)
	}
	d.holdsNothing(t)
	// One recorded before the put-back began is kept.
	d = c
	if err := rotates(); err != nil {
		t.Fatal(err)
	}
	if err := d.svc.Abandon(id); err == nil {
		t.Error("abandoned with the key change")
	}
	d.isLeftWhole(t, "rotated before the abandon")
}
