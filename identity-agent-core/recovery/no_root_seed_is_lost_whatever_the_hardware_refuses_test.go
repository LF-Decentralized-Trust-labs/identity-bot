package recovery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// aMoodyWrapper is hardware that works, and does not open what ends as one of refuses.
type aMoodyWrapper struct {
	seedwraptest.Wrapper
	refuses map[string]bool
}

// What the hardware may refuse ends so: the seed in use, and the copy.
const (
	theOneInUse = "(in use)"
	theCopyOfIt = "(a copy)"
)

func (w aMoodyWrapper) Unwrap(b []byte) ([]byte, error) {
	for _, end := range []string{theOneInUse, theCopyOfIt} {
		if wrapped, is := bytes.CutSuffix(b, []byte(end)); is {
			if w.refuses[end] {
				return nil, errors.New("this hardware did not wrap it")
			}
			return w.Wrapper.Unwrap(wrapped)
		}
	}
	return w.Wrapper.Unwrap(b)
}

// aSealedSeed is the file of seed under this hardware, with what it wrapped ending as end.
func aSealedSeed(t *testing.T, seed []byte, end string) []byte {
	t.Helper()
	dir := t.TempDir()
	at := filepath.Join(dir, theSeedsFile)
	if err := errors.Join(os.MkdirAll(filepath.Dir(at), 0o700), os.WriteFile(at, seed, 0o600)); err != nil {
		t.Fatal(err)
	}
	_, err := secureenclave.LoadRootSeed(dir)
	file, unread := os.ReadFile(at)
	var envelope map[string]any
	if err := errors.Join(err, unread, json.Unmarshal(file, &envelope)); err != nil {
		t.Fatal(err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(envelope["blob"].(string))
	if err != nil {
		t.Fatal(err)
	}
	envelope["blob"] = base64.StdEncoding.EncodeToString(append(wrapped, end...))
	if file, err = json.Marshal(envelope); err != nil {
		t.Fatal(err)
	}
	return file
}

// Whatever the seed in use and the kept copy are, whether another identity came since or
// not, whatever is done, and wherever that stops: no sound seed is gone once the hardware
// opens all of them and all can be read, and an identity that came since has its seed in
// use where that was on the device at all.
func TestNoSeedIsLostWhateverTheHardwareRefuses(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a file nobody may read cannot be made here")
	}
	seedwraptest.ThisMachineCanProtectASeed(t)
	refuses := map[string]bool{}
	t.Cleanup(secureenclave.UseSeedWrapper(aMoodyWrapper{seedwraptest.Wrapper{Works: true}, refuses}))
	t.Cleanup(func() { aSeedWasMoved = func() {} })

	const id, came = "00000000-0000-4000-8000-000000000001", "EAnIdentityThatCameSince"
	own, itsKeys, written := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{9}, 64), bytes.Repeat([]byte{8}, 64)
	type aFile struct {
		name       string
		body, seed []byte
		unreadable bool
		refused    bool
	}
	states := func(end string) []aFile {
		all := []aFile{{name: "damaged", body: []byte("damaged")}, {name: "none"}}
		for name, seed := range map[string][]byte{"the later one's": itsKeys, "the earlier one's": own} {
			sealed := aSealedSeed(t, seed, "")
			all = append(all, aFile{name: name, body: sealed, seed: seed}, aFile{name: name + ", unreadable", body: sealed, seed: seed, unreadable: true},
				aFile{name: name + ", refused", body: aSealedSeed(t, seed, end), seed: seed, refused: true})
		}
		return all
	}
	from, err := backup.OwnKeyPath{}.SigningSeed(itsKeys, 0)
	if err != nil {
		t.Fatal(err)
	}
	identity := store.IdentityState{AID: came, PublicKey: NormalizePublicKeyB64(ed25519.NewKeyFromSeed(from).Public().(ed25519.PublicKey))}
	type anAct struct {
		begun string // the put-back's code before it
		does  func(d *aDevice) error
	}
	starts := func(d *aDevice) error { // as a start and a log-in (server.finishPuttingBack)
		var failed error
		for marked := range d.svc.PuttingBack() {
			failed = errors.Join(failed, d.svc.Abandon(marked))
		}
		d.svc.PutBackASeedThatWasLeft()
		return failed
	}
	acts := map[string]anAct{
		"a start":            {AbandonedByAnOwner, starts},
		"an abandon":         {"", func(d *aDevice) error { return d.svc.Abandon(id) }},
		"a cancel":           {"", func(d *aDevice) error { _, err := d.svc.EndBegun(id); return err }},
		"a cancel, put back": {AbandonedByAnOwner, func(d *aDevice) error { _, err := d.svc.EndBegun(id); return err }},
		"a reset":            {AbandonedByAnOwner, func(d *aDevice) error { return d.svc.EndAtAReset(id, d.store.ResetAll) }},
	}
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	rows, stopped, ended := 0, 0, map[string]int{}

	row := func(name string, inUse, copied aFile, another, back bool, act anAct, stopsAt int, opensFirst string) (moved int) {
		rows++
		d.dir = filepath.Join(t.TempDir(), "data")
		if err := d.store.ResetAll(); err != nil {
			t.Fatal(err)
		}
		if another {
			if err := store.RecordAFixtureIdentity(d.store, identity); err != nil {
				t.Fatal(err)
			}
		}
		refuses[theOneInUse], refuses[theCopyOfIt] = true, true
		svc := &Service{DataDir: d.dir}
		at := filepath.Join(svc.beforeDir(id), whereTheSeedIsKept)
		kept := &whatTheImportReplaced{}
		switch {
		case back:
			at = whereACopyIsOnceBack(svc.beforeDir(id), whereTheSeedIsKept)
		case copied.body == nil:
			kept.Created = []string{theSeedsFile}
		default:
			kept.Existed = []string{theSeedsFile}
		}
		var unreadable []string
		write := func(path string, file aFile) {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if file.body == nil {
				return
			}
			if err := os.WriteFile(path, file.body, 0o600); err != nil {
				t.Fatal(err)
			}
			if file.unreadable {
				unreadable = append(unreadable, path)
				_ = os.Chmod(path, 0)
			}
		}
		write(at, copied)
		write(filepath.Join(d.dir, theSeedsFile), inUse)
		before := seedMark(own)
		if copied.seed != nil {
			before = seedMark(copied.seed)
		} else if copied.body == nil && !back {
			before = ""
		}
		rec := &sessionRecord{Session: Session{ID: id, State: SessionActivating, Stage: StageWritten, FreshMachine: true,
			IdentityAID: testRecoveryAID, PuttingBack: act.begun}, Wrote: &whatTheRestoreWrote{Seed: seedMark(written)}, SeedBefore: before}
		if err := errors.Join(svc.writeSession(rec), kept.writeTo(svc.beforeDir(id))); err != nil {
			t.Fatal(err)
		}

		aSeedWasMoved = func() {
			if moved++; moved == stopsAt {
				panic("stopped")
			}
		}
		asks := func(does func(d *aDevice) error) (err error) {
			defer func() {
				if why := recover(); why != nil {
					if why != "stopped" {
						panic(why)
					}
					err = errors.New("stopped")
				}
			}()
			return does(d)
		}
		d.starts(t)
		if asks(act.does) == nil {
			ended[name]++
		}
		if stopsAt > 0 && moved < stopsAt {
			return moved
		}
		first := moved
		aSeedWasMoved = func() {}
		if stopsAt > 0 {
			stopped++
			d.starts(t)
			_ = starts(d)
			_ = act.does(d) // asked again
		}
		if opensFirst != "" {
			refuses[opensFirst] = false
			d.starts(t)
			_ = starts(d)
		}
		// The hardware opens everything, and all can be read.
		clear(refuses)
		_ = filepath.WalkDir(d.dir, func(path string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				_ = os.Chmod(path, 0o600)
			}
			return nil
		})
		d.starts(t)
		if len(d.svc.sessions) > 0 {
			_ = act.does(d) // where it was to be asked again
		}
		for range 2 {
			d.starts(t)
			_ = starts(d)
			if another && len(d.svc.sessions) > 0 {
				_, _ = d.svc.EndBegun(id) // which the refusal of a put-back names there
			}
		}

		here := map[string]bool{}
		if err := filepath.WalkDir(d.dir, func(path string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return err
			}
			if seed, err := secureenclave.TheSeedAt(d.dir, path); err == nil {
				here[seedMark(seed)] = true
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, file := range []aFile{inUse, copied} {
			if file.seed != nil && !here[seedMark(file.seed)] {
				t.Errorf("%s: %s is gone", name, file.name)
			}
		}
		now, _ := secureenclave.LoadRootSeed(d.dir)
		if holds, err := d.store.GetIdentity(); err != nil {
			t.Fatal(err)
		} else if holds != nil && (bytes.Equal(inUse.seed, itsKeys) || bytes.Equal(copied.seed, itsKeys)) && !bytes.Equal(now, itsKeys) {
			t.Errorf("%s: the identity that came since does not have its seed in use", name)
		}
		return first
	}
	inUses, copies := states(theOneInUse), states(theCopyOfIt)
	for asked, act := range acts {
		for _, inUse := range inUses {
			for _, copied := range copies {
				for _, another := range []bool{false, true} {
					for _, back := range []bool{false, true} {
						if back && act.begun == "" {
							continue // nothing is back before its put-back begins
						}
						name := asked + ", in use " + inUse.name + ", the copy " + copied.name
						if another {
							name += ", another identity came since"
						}
						if back {
							name += ", put back before"
						}
						moved := row(name, inUse, copied, another, back, act, 0, "")
						for n := 1; n <= moved; n++ {
							row(name+", stopped", inUse, copied, another, back, act, n, "")
						}
						if inUse.refused || copied.refused {
							row(name+", the one in use opens first", inUse, copied, another, back, act, 0, theOneInUse)
							row(name+", the copy opens first", inUse, copied, another, back, act, 0, theCopyOfIt)
						}
					}
				}
			}
		}
	}
	went := 0
	for _, n := range ended {
		went += n
	}
	if rows < 1000 || stopped < 300 || went < 300 {
		t.Errorf("too little was asked: %d rows, %d stopped, %d ended", rows, stopped, went)
	}
	t.Logf("%d rows, %d stopped, %d ended", rows, stopped, went)
}
