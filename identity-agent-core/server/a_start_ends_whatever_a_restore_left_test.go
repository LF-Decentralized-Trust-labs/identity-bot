package server

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/devicekind"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// disks are the copies taken while a restore runs, by the point each was
// taken at, in order.
type disks struct {
	mu     sync.Mutex
	points []string
	at     map[string]string
}

func (d *disks) keep(t *testing.T, point, dir string) {
	copied := diskOf(t, dir)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.at == nil {
		d.at = map[string]string{}
	}
	if _, again := d.at[point]; !again {
		d.points = append(d.points, point)
		d.at[point] = copied
	}
}

// eachStep has svc keep the disk of dir at every step an import and a put-back
// take: a list held is files about to be written, and let go, files written.
func (d *disks) eachStep(t *testing.T, svc *recovery.Service, dir string, putBack func() bool) {
	of := func(step string) string {
		if putBack() {
			return "put-back: " + step
		}
		return "import: " + step
	}
	hold, setAside, changed, back := svc.HoldTheLists, svc.SetAsideWhatThisMachinesSeedMade, svc.TheRootSeedChanged, svc.TheRestoreWasPutBack
	svc.HoldTheLists = func() func() {
		d.keep(t, of("no file written"), dir)
		loadAgain := hold()
		return func() { d.keep(t, of("the files written"), dir); loadAgain() }
	}
	svc.SetAsideWhatThisMachinesSeedMade = func(id string) error {
		d.keep(t, of("what it replaces kept"), dir)
		err := setAside(id)
		d.keep(t, of("the seed's things set aside"), dir)
		return err
	}
	svc.TheRestoreWasPutBack = func(id string) {
		d.keep(t, of("the database written"), dir)
		back(id)
		d.keep(t, of("what was set aside taken up"), dir)
	}
	svc.TheRootSeedChanged = func() {
		changed()
		d.keep(t, of("the seed changed"), dir)
	}
}

// also keeps, as point, the disk at from with what do does to it.
func (d *disks) also(t *testing.T, point, from string, do func(dir string)) {
	t.Helper()
	dir := diskOf(t, from)
	do(dir)
	d.points, d.at[point] = append(d.points, point), dir
}

// starts is a server started on dir, or a failure where the start does not end.
func starts(t *testing.T, dir string, kind devicekind.Kind, before func(*CoreServer)) *CoreServer {
	t.Helper()
	s, err := New(Config{DataDir: dir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: kind})
	if err != nil {
		t.Fatal(err)
	}
	if before != nil {
		before(s)
	}
	started := make(chan error, 1)
	go func() { started <- s.Start() }()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the start does not end")
	}
	t.Cleanup(s.Stop)
	return s
}

// nothingIsHalfPutBack fails unless each file the import was to write is, on s,
// as it was kept, or gone where there was none, with nothing set aside, no
// session, and nothing kept any longer. kept is where the import kept them, on
// the disk s was started from before it started.
func nothingIsHalfPutBack(t *testing.T, s *CoreServer, kept map[string][]byte) {
	t.Helper()
	for rel, was := range kept {
		if rel == ".port" || bytes.HasPrefix(was, []byte("SQLite format 3")) {
			// Each start writes its own port, and a database is put back
			// into the one there, not as the same bytes (itsLogHolds).
			continue
		}
		is, err := os.ReadFile(filepath.Join(s.DataDir, rel))
		if was == nil && !os.IsNotExist(err) {
			t.Errorf("%s is still there (%v)", rel, err)
		}
		if was != nil && !bytes.Equal(is, was) {
			t.Errorf("%s is not as it was (%v)", rel, err)
		}
	}
	if s.aRestoreSetSomethingAside() {
		t.Error("something is still set aside")
	}
	if in := s.recoveryService().InProgress(); len(in) != 0 {
		t.Errorf("%d sessions are held", len(in))
	}
	if left, err := os.ReadDir(filepath.Join(s.DataDir, "recovery_sessions")); err != nil || len(left) != 0 {
		t.Errorf("of the sessions %v is left, %v", left, err)
	}
	if held, err := s.DataStore.GetIdentity(); err != nil || held != nil {
		t.Errorf("it holds %+v, %v", held, err)
	}
}

// whatWasKept is each file the only import on the disk at dir was to write, as
// it was before, nil where there was none; and the directory it is kept in.
func whatWasKept(t *testing.T, dir string) (map[string][]byte, string) {
	t.Helper()
	at := keptBy(t, dir)
	raw, err := os.ReadFile(filepath.Join(at, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record struct{ Existed, Created []string }
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	kept := map[string][]byte{}
	for _, rel := range record.Created {
		kept[rel] = nil
	}
	for _, rel := range record.Existed {
		if kept[rel], err = os.ReadFile(filepath.Join(at, "files", rel)); err != nil {
			t.Fatal(err)
		}
	}
	return kept, at
}

// halfOfTheFilesAreBack writes back every other file, as a put-back stopped
// among them leaves it, always the same ones. The identifiers the restore
// published are among those left.
func halfOfTheFilesAreBack(t *testing.T, dir string, kept map[string][]byte) {
	t.Helper()
	other := false
	for _, rel := range slices.Sorted(maps.Keys(kept)) {
		was := kept[rel]
		if rel == pairwiseFile || bytes.HasPrefix(was, []byte("SQLite format 3")) { // a database is put back whole, or not at all
			continue
		}
		if other = !other; !other {
			continue
		}
		var err error
		if was == nil {
			err = os.RemoveAll(filepath.Join(dir, rel))
		} else {
			err = os.WriteFile(filepath.Join(dir, rel), was, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A machine stopped at any step of a refused restore's put-back, or of the
// import before it, starts, and is as it began. Stopped again at any step of
// that start, the next one ends it.
func TestAStartEndsAPutBackStoppedAtAnyStep(t *testing.T) {
	refuses := func(t *testing.T, w *aCheckWorld, code string) string {
		w.told(t, store.ExchangeKindRestoreIdentity)
		approved, id := w.begun(t)
		w.approveRestore(t, approved, false)
		if state, c := w.settledLive(t, id); state != restoreStateRefused || c != code {
			t.Fatalf("the restore ended %s (%s)", state, c)
		}
		return id
	}
	for _, of := range []aPutBackOf{
		{"refused", "duplicity", 15, func(t *testing.T, w *aCheckWorld, svc *recovery.Service, puttingBack *atomic.Bool) string {
			svc.RotateRestored = func(string, recovery.RotateWith) (*recovery.RotationResult, error) {
				puttingBack.Store(true)
				return nil, &recovery.ErrDuplicitousHistory{Duplicity: recovery.Duplicity{At: 1, Why: "a rival event"}}
			}
			return refuses(t, w, "duplicity")
		}},
		{"its import failed", "internal", 15, func(t *testing.T, w *aCheckWorld, svc *recovery.Service, puttingBack *atomic.Bool) string {
			onceTheSeedIsStored(w.fresh, func() {
				inTheDatabase(t, w.fresh, `CREATE TRIGGER stops BEFORE INSERT ON identity BEGIN SELECT RAISE(ABORT, 'stopped'); END`)
			})
			setFor(t, aRefusedRestoreIsAboutToBePutBack, func() {
				if puttingBack.CompareAndSwap(false, true) { // not in the starts after it
					inTheDatabase(t, w.fresh, `DROP TRIGGER stops`)
				}
			})
			return refuses(t, w, "internal")
		}},
		{"abandoned by its owner", recovery.AbandonedByAnOwner, 15, func(t *testing.T, w *aCheckWorld, svc *recovery.Service, puttingBack *atomic.Bool) string {
			asked := make(chan struct{})
			var once sync.Once
			svc.RotateRestored = func(string, recovery.RotateWith) (*recovery.RotationResult, error) {
				once.Do(func() { close(asked) })
				return nil, &recovery.ErrWaitingForWitnesses{}
			}
			w.told(t, store.ExchangeKindRestoreIdentity)
			approved, id := w.begun(t)
			w.approveRestore(t, approved, false)
			select {
			case <-asked:
			case <-time.After(30 * time.Second):
				t.Fatal("the restore did not reach its rotation")
			}
			puttingBack.Store(true)
			at := "/api/recovery/sessions/" + recovery.SessionIDFor(id) + "/abandon"
			var rec *httptest.ResponseRecorder
			afterAPass(t, "the restore was abandoned", func() bool {
				rec = w.ownerCalls(t, "POST", at)
				return rec.Code != http.StatusConflict
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("not abandoned: %d %s", rec.Code, rec.Body)
			}
			if state, c := w.settledLive(t, id); state != restoreStateRefused || c != recovery.AbandonedByAnOwner {
				t.Fatalf("the restore ended %s (%s)", state, c)
			}
			return id
		}},
	} {
		t.Run(of.name, func(t *testing.T) { aStartEndsAPutBackOf(t, of) })
	}
}

// aPutBackOf is a way a restore an owner approved ends with its put-back.
type aPutBackOf struct {
	name, code string
	stops      int
	// ends runs the restore to that end and answers its exchange. puttingBack
	// is set before anything is put back.
	ends func(t *testing.T, w *aCheckWorld, svc *recovery.Service, puttingBack *atomic.Bool) (id string)
}

func aStartEndsAPutBackOf(t *testing.T, of aPutBackOf) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) { holdsTwoAgentsAUtilityAndSignIns(t, o.m.CoreServer) })
	machine, made := aMachineThatStartedAndOfferedItself(t, rl)
	w.onto(t, machine)
	w.founded.srv.Close()
	listed := whatItLists(t, machine)
	svc := w.fresh.recoveryService()
	var stops disks
	var refused atomic.Bool
	stops.eachStep(t, svc, w.fresh.DataDir, refused.Load)
	id := of.ends(t, w, svc, &refused)
	machine.Stop() // one device runs at a time, as in one process each
	marked := stops.at["put-back: no file written"]
	kept, _ := whatWasKept(t, marked)

	stops.also(t, "put-back: half of the files written", marked, func(dir string) { halfOfTheFilesAreBack(t, dir, kept) })
	stops.also(t, "put-back: one thing set aside taken up", stops.at["put-back: the database written"], func(dir string) {
		aside := filepath.Join(dir, setAsideDirName, "files")
		files, err := os.ReadDir(aside)
		if err != nil || len(files) < 2 {
			t.Fatalf("set aside: %v, %v", files, err)
		}
		if err := os.Rename(filepath.Join(aside, files[0].Name()), filepath.Join(dir, files[0].Name())); err != nil {
			t.Fatal(err)
		}
	})
	stops.also(t, "put-back: what was kept half removed", stops.at["put-back: the seed changed"], func(dir string) {
		_, at := whatWasKept(t, dir)
		if err := os.Remove(filepath.Join(at, "record.json")); err != nil {
			t.Fatal(err)
		}
	})
	stops.also(t, "put-back: two of them, one halfway", marked, func(dir string) {
		anotherIsPutBackToo(t, dir)
		halfOfTheFilesAreBack(t, dir, kept)
	})
	if written, ok := stops.at["import: the files written"]; ok {
		stops.also(t, "import: half of the files written", written, func(dir string) { halfOfTheFilesAreBack(t, dir, kept) })
	}

	ends := func(t *testing.T, dir, code string, before func(*CoreServer)) {
		again := starts(t, dir, devicekind.Machine, func(s *CoreServer) {
			s.relayTLS, s.relayClient = rl.TLS(), rl.Client()
			if before != nil {
				before(s)
			}
		})
		if after, err := secureenclave.LoadRootSeed(again.DataDir); err != nil || !bytes.Equal(after, made.seed) {
			t.Errorf("its seed is not its own (%v)", err)
		}
		nothingIsHalfPutBack(t, again, kept)
		if lists := whatItLists(t, again); !maps.Equal(lists, listed) {
			t.Errorf("it lists %v, and listed %v", lists, listed)
		}
		theRelaySessionIsOn(t, again, made.enrolment.AID, "once started")
		if offer, err := os.ReadFile(filepath.Join(dir, pairingOfferFileName)); !bytes.Equal(offer, made.offer) {
			t.Errorf("its offer is not as it was (%v)", err)
		}
		if ex, err := again.DataStore.FoundingExchange(id); err != nil || ex.State != restoreStateRefused || ex.Refusal != code {
			t.Errorf("the exchange ended %+v, %v, not %s", ex, err, code)
		}
	}
	if len(stops.points) != of.stops {
		t.Fatalf("stopped at %q", stops.points)
	}
	for _, point := range stops.points {
		t.Run(point, func(t *testing.T) {
			code := of.code
			if strings.HasPrefix(point, "import") {
				code = "interrupted"
			}
			dir := stops.at[point]
			first := diskOf(t, dir)
			var second disks
			ends(t, first, code, func(s *CoreServer) {
				if point != "put-back: no file written" && point != "import: the files written" {
					return
				}
				second.eachStep(t, s.recoveryService(), first, func() bool { return true })
			})
			for _, again := range second.points {
				t.Run("then "+again, func(t *testing.T) { ends(t, second.at[again], code, nil) })
			}
		})
	}
}

// A machine stopped as its restore finishes, once nothing is left to restore,
// goes live at its next start.
func TestAStartGoesLiveWithARestoreStoppedAsItFinished(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	w := aCheckOfABackupMadeAfter(t, func(o *anOrganisation) { holdsTwoAgentsAUtilityAndSignIns(t, o.m.CoreServer) })
	machine, made := aMachineThatStartedAndOfferedItself(t, rl)
	w.onto(t, machine)
	w.founded.srv.Close()
	before := diskOf(t, machine.DataDir)
	svc := machine.recoveryService()
	var stops disks
	receipted, live := svc.RotationReceipted, svc.TheRestoreIsLive
	svc.RotationReceipted = func(aid string) (bool, string, error) {
		held, why, err := receipted(aid)
		if held {
			stops.keep(t, "receipted", machine.DataDir)
		}
		return held, why, err
	}
	svc.TheRestoreIsLive = func(id string) {
		stops.keep(t, "finished", machine.DataDir)
		live(id)
		stops.keep(t, "what was set aside given up", machine.DataDir)
	}
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	w.approveRestore(t, code, false)
	if state, c := w.settledLive(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	machine.Stop()
	// A machine that stopped where its session was forgotten first.
	stops.also(t, "forgotten, what it replaced still kept", stops.at["receipted"], func(dir string) {
		_, kept := whatWasKept(t, dir)
		if err := os.Remove(strings.TrimSuffix(kept, ".before") + ".json"); err != nil {
			t.Fatal(err)
		}
	})
	// Its owner's wait had ended, and its rotation is made: it is carried on, by
	// what the start runs once it holds what it starts, and by nothing sooner.
	stops.also(t, "receipted, its owner's wait ended", stops.at["receipted"], func(dir string) {
		s, err := New(Config{DataDir: dir, EntityType: "individual", LocalOwnerSecret: testOwnerSecret, DeviceKind: devicekind.Machine})
		if err != nil {
			t.Fatal(err)
		}
		defer stopsForReal(s)
		if err := s.DataStore.RefuseRestoreStillPuttingBack(id, codeOwnerDidNotSign); err != nil {
			t.Fatal(err)
		}
		s.endRestoreExchangesLeftByARestart()
		s.restoreWork().Wait()
		if ex, err := s.DataStore.FoundingExchange(id); err != nil || ex.State != restoreStateRestoring {
			t.Errorf("before the start carries it on, the exchange is %+v, %v", ex, err)
		}
	})
	ownSeedBack := diskOf(t, stops.at["forgotten, what it replaced still kept"])
	for _, point := range stops.points {
		t.Run(point, func(t *testing.T) {
			again := starts(t, stops.at[point], devicekind.Machine, func(s *CoreServer) { s.relayTLS, s.relayClient = rl.TLS(), rl.Client() })
			afterAPass(t, "the restore went live", func() bool {
				ex, err := again.DataStore.FoundingExchange(id)
				return err == nil && ex.State == restoreStateLive
			})
			if held := again.thisIdentityAgentsIdentifier(); held != w.aid {
				t.Errorf("it holds %q", held)
			}
			if seed, err := secureenclave.LoadRootSeed(again.DataDir); err != nil || bytes.Equal(seed, made.seed) {
				t.Errorf("its seed is not the restored one (%v)", err)
			}
			if again.aRestoreSetSomethingAside() {
				t.Error("something is still set aside")
			}
			if left, _ := os.ReadDir(filepath.Join(again.DataDir, "recovery_sessions")); len(left) != 0 {
				t.Errorf("of the sessions %v is left", left)
			}
			listsAll(t, "once live", again, assetsRestored, "old", "A")
		})
	}
	// Not one whose put-back had begun: the machine's own seed is back.
	t.Run("its own seed back, its session gone", func(t *testing.T) {
		dir := ownSeedBack
		own := filepath.Join(dir, "secureenclave")
		if err := os.RemoveAll(own); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(own, os.DirFS(filepath.Join(before, "secureenclave"))); err != nil {
			t.Fatal(err)
		}
		again := starts(t, dir, devicekind.Machine, func(s *CoreServer) { s.relayTLS, s.relayClient = rl.TLS(), rl.Client() })
		again.restoreWork().Wait()
		if ex, err := again.DataStore.FoundingExchange(id); err != nil || ex.State == restoreStateLive {
			t.Errorf("a restore being put back went live: %v", err)
		}
		whatWasKept(t, dir) // what it replaced is still there to put back
	})
}

// A device that started part-way through a recovery by the words loads the
// assets and the identifiers it restored. Abandoned, the recovery leaves none of
// them in the engine, and none published.
func TestAnAbandonedRecoveryLeavesNoAssetInTheEngine(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aPersonsWitnessedIdentityOn(t, old, bob)
	holdsTwoAgentsAUtilityAndSignIns(t, old)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")

	fresh := aStartedDevice(t, rl)
	listed := whatItLists(t, fresh)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	var stops disks
	stops.eachStep(t, fresh.recoveryService(), fresh.DataDir, func() bool { return false })
	stopsBeforeItsRotation(fresh)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code == http.StatusOK || stops.at["import: the seed changed"] == "" {
		t.Fatalf("the recovery did not stop between its import and its rotation: %d %s", w.Code, w.Body)
	}
	s := starts(t, stops.at["import: the seed changed"], devicekind.PersonsDevice,
		func(s *CoreServer) { s.relayTLS, s.relayClient = rl.TLS(), rl.Client() })
	stopsBeforeItsRotation(s)
	if w := activateAgain(t, s, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished without its rotation")
	}
	names := strings.Fields(assetsRestored)
	for _, name := range names {
		if k, err := s.KeriDriver.GetKel(name); err != nil || k == nil {
			t.Fatalf("the engine holds no key log of %s before the abandon, so this proves nothing: %v", name, err)
		}
	}
	if w := abandons(t, s, theOnlySession(t, s).ID, local); w.Code != http.StatusOK {
		t.Fatalf("not abandoned: %d %s", w.Code, w.Body)
	}
	for _, name := range names {
		if k, err := s.KeriDriver.GetKel(name); err == nil && k != nil {
			t.Errorf("the engine still holds the key log of %s", name)
		}
	}
	if lists := whatItLists(t, s); !maps.Equal(lists, listed) {
		t.Errorf("it lists %v, and listed %v", lists, listed)
	}
	nothingWasMadeOn(t, s)
}

// A recovery whose rotation is made does not finish on a device that no longer
// holds the root seed it restored. The same backup is recovered again, and that
// ends it.
func TestARecoveryWithoutItsRootSeedIsNotFinishedAndIsDoneAgain(t *testing.T) {
	archive, device, _, carol := aRecoveryWithTwoWitnesses(t)
	carol.closed.Store(true)
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("the recovery did not wait for its second witness: %d %s", w.Code, w.Body)
	}
	if err := os.Remove(filepath.Join(device.DataDir, "secureenclave", "root_seed.key")); err != nil {
		t.Fatal(err)
	}
	carol.closed.Store(false)
	if w := activateAgain(t, device, sealTestMnemonic); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "root seed") {
		t.Fatalf("finished without a root seed: %d %s", w.Code, w.Body)
	}
	if w := restoreThrough(t, device, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the backup is not recovered again: %d %s", w.Code, w.Body)
	}
	if !secureenclave.ARootSeedIsStored(device.DataDir) || device.keyCanSign() != nil {
		t.Errorf("the recovered identity cannot sign: %v", device.keyCanSign())
	}
	if left, _ := os.ReadDir(filepath.Join(device.DataDir, "recovery_sessions")); len(left) != 0 {
		t.Errorf("of the recoveries %v is left", left)
	}
}

// Two put-backs that were cut off do not keep each other from ending: a start
// finishes both, in whichever order, and the device is as it began.
func TestAStartEndsTwoPutBacksThatWereCutOff(t *testing.T) {
	r := aRecoveryImportedAndNotRotated(t)
	r.device.Stop()
	sessions := filepath.Join(r.device.DataDir, "recovery_sessions")
	kept, _ := whatWasKept(t, r.device.DataDir)
	anotherIsPutBackToo(t, r.device.DataDir)
	halfOfTheFilesAreBack(t, r.device.DataDir, kept)
	// Copies the stop left are gone first, so a full disk has their room.
	left := filepath.Join(r.device.DataDir, ".restoring-left-by-the-stop")
	if err := os.Mkdir(left, 0o700); err != nil {
		t.Fatal(err)
	}

	s := starts(t, r.device.DataDir, devicekind.PersonsDevice, func(s *CoreServer) {
		s.relayTLS, s.relayClient = r.rl.TLS(), r.rl.Client()
		svc := s.recoveryService()
		hold := svc.HoldTheLists
		svc.HoldTheLists = func() func() {
			if isThere(left) {
				t.Error("what the stop left is still on the disk as the put-back begins")
			}
			return hold()
		}
	})
	if left, err := os.ReadDir(sessions); err != nil || len(left) != 0 {
		t.Errorf("of the recoveries %v is left, %v", left, err)
	}
	if err := s.recoveryService().AnotherIsUnderWay(""); err != nil {
		t.Errorf("the device takes no other recovery: %v", err)
	}
	r.isAsItBegan(t, s)
}

// anotherIsPutBackToo marks the one recovery dir holds as being put back, and
// lays a second beside it that kept the same.
func anotherIsPutBackToo(t *testing.T, dir string) {
	t.Helper()
	at := keptBy(t, dir)
	raw, err := os.ReadFile(strings.TrimSuffix(at, ".before") + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	session := saved["session"].(map[string]any)
	if session["putting_back"] == nil {
		session["putting_back"] = recovery.AbandonedByAnOwner
	}
	sessions, other := filepath.Dir(at), "00000000-0000-4000-8000-000000000001"
	if err := os.CopyFS(filepath.Join(sessions, other+".before"), os.DirFS(at)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{strings.TrimSuffix(filepath.Base(at), ".before"), other} {
		session["id"] = id
		if raw, err = json.Marshal(saved); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sessions, id+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
