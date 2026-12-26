package recovery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
// use where that was on the device at all. Each act ends the recovery, or its answer
// names one that does, also where a seed never can be read or is refused for ever; it is
// held up only where the answer says that a seed is to be read first.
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
	const laterOnes, earlierOnes, recoverys = "the later one's", "the earlier one's", "the recovery's own"
	states := func(end string, seeds map[string][]byte) []aFile {
		all := []aFile{{name: "damaged", body: []byte("damaged")}, {name: "none"}}
		for name, seed := range seeds {
			sealed := aSealedSeed(t, seed, "")
			all = append(all, aFile{name: name, body: sealed, seed: seed}, aFile{name: name + ", unreadable", body: sealed, seed: seed, unreadable: true},
				aFile{name: name + ", refused", body: aSealedSeed(t, seed, end), seed: seed, refused: true})
		}
		return all
	}
	keyOf := func(seed []byte) string {
		from, err := backup.OwnKeyPath{}.SigningSeed(seed, 0)
		if err != nil {
			t.Fatal(err)
		}
		return NormalizePublicKeyB64(ed25519.NewKeyFromSeed(from).Public().(ed25519.PublicKey))
	}
	// What the device holds, and the seed that makes its key.
	const nobody, another, elsewhere, theRestored = "", ", another identity came since",
		", one whose key is made elsewhere came since", ", the one restored is held"
	identities := map[string]store.IdentityState{
		another:     {AID: came, PublicKey: keyOf(itsKeys)},
		elsewhere:   {AID: came, PublicKey: keyOf(bytes.Repeat([]byte{3}, 64))},
		theRestored: {AID: testRecoveryAID, PublicKey: keyOf(written)},
	}
	seedOf := map[string][]byte{came: itsKeys, testRecoveryAID: written}
	type anAct struct {
		begun string // the put-back's code before it
		does  func(d *aDevice) error
		// approved is that an owner approved it, on a machine.
		approved bool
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
		"a start":            {begun: AbandonedByAnOwner, does: starts},
		"an abandon":         {does: func(d *aDevice) error { return d.svc.Abandon(id) }},
		"a cancel":           {does: func(d *aDevice) error { _, err := d.svc.EndBegun(id); return err }},
		"a cancel, put back": {begun: AbandonedByAnOwner, does: func(d *aDevice) error { _, err := d.svc.EndBegun(id); return err }},
		"a reset":            {begun: AbandonedByAnOwner, does: func(d *aDevice) error { return d.svc.EndAtAReset(id, d.store.ResetAll) }},
		"a machine's start":  {begun: AbandonedByAnOwner, does: starts, approved: true},
	}
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	rows, stopped, ended := 0, 0, map[string]int{}

	// waysOut is what a person who does what the answers name reaches while the hardware and
	// the disk stay as they are.
	waysOut := func(name string, act anAct, unread bool, err error) {
		var says string
		for range 4 {
			if d.starts(t); len(d.svc.sessions) == 0 {
				return
			}
			says = strings.ToLower(fmt.Sprint(err))
			if act.begun != "" {
				says = wayOut(d.svc.noteWhatEnds(d.svc.sessions[id]))
			}
			switch {
			case strings.Contains(says, "cancel it"):
				_, err = d.svc.EndBegun(id)
			case strings.Contains(says, "reset this device"):
				err = d.svc.EndAtAReset(id, d.store.ResetAll)
			case strings.Contains(says, "activate it again") && !strings.Contains(says, "abandon it"):
				return
			default:
				err = d.svc.Abandon(id)
			}
		}
		if d.starts(t); len(d.svc.sessions) > 0 && !unread {
			t.Errorf("%s: nothing ends it that the answers name: %s; %v", name, says, err)
		}
	}
	row := func(name string, inUse, copied aFile, holds string, back, empty bool, act anAct, stopsAt int, opensFirst string) (moved int) {
		rows++
		d.dir = filepath.Join(t.TempDir(), "data")
		if err := d.store.ResetAll(); err != nil {
			t.Fatal(err)
		}
		if holds != nobody {
			if err := store.RecordAFixtureIdentity(d.store, identities[holds]); err != nil {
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
		if act.approved {
			rec.Session.ApprovedTip = "Eapproved"
		}
		if err := errors.Join(svc.writeSession(rec), kept.writeTo(svc.beforeDir(id))); err != nil {
			t.Fatal(err)
		}
		if empty {
			if err := os.Truncate(filepath.Join(svc.beforeDir(id), "record.json"), 0); err != nil {
				t.Fatal(err)
			}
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
		err := asks(act.does)
		if err == nil {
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
		} else if opensFirst == "" {
			// Beside another identity it waits for nothing. One that is not being put back can
			// still be finished, and one an owner approved is its owner's to end.
			waits := act.approved || holds != another && holds != elsewhere && (inUse.unreadable || copied.unreadable) || act.begun == "" && copied.refused
			waysOut(name, act, waits, err)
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
			if holds != nobody && len(d.svc.sessions) > 0 {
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
		is, err := d.store.GetIdentity()
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range []aFile{inUse, copied} {
			if bytes.Equal(file.seed, written) && (act.approved || is == nil || is.AID != testRecoveryAID) {
				continue // the recovery's own goes with the identity it restored
			}
			if file.seed != nil && !here[seedMark(file.seed)] {
				t.Errorf("%s: %s is gone", name, file.name)
			}
		}
		now, _ := secureenclave.LoadRootSeed(d.dir)
		if is != nil && holds != elsewhere && !act.approved { // a machine's goes with its database, which is not among these files
			if its := seedOf[is.AID]; (bytes.Equal(inUse.seed, its) || bytes.Equal(copied.seed, its)) && !bytes.Equal(now, its) {
				t.Errorf("%s: the identity held does not have its seed in use", name)
			}
		}
		return first
	}
	inUses := states(theOneInUse, map[string][]byte{laterOnes: itsKeys, earlierOnes: own, recoverys: written})
	copies := states(theCopyOfIt, map[string][]byte{laterOnes: itsKeys, earlierOnes: own})
	for asked, act := range acts {
		for _, inUse := range inUses {
			for _, copied := range copies {
				for _, holds := range []string{nobody, another, elsewhere, theRestored} {
					for _, back := range []bool{false, true} {
						if back && act.begun == "" || act.approved && (holds == another || holds == elsewhere) {
							continue // nothing is back before its put-back begins, and none comes onto a machine
						}
						name := asked + ", in use " + inUse.name + ", the copy " + copied.name + holds
						if back {
							name += ", put back before"
						}
						row(name+", the record empty", inUse, copied, holds, back, true, act, 0, "")
						moved := row(name, inUse, copied, holds, back, false, act, 0, "")
						if holds == elsewhere {
							continue
						}
						for n := 1; n <= moved; n++ {
							row(name+", stopped", inUse, copied, holds, back, false, act, n, "")
						}
						if inUse.refused || copied.refused {
							row(name+", the one in use opens first", inUse, copied, holds, back, false, act, 0, theOneInUse)
							row(name+", the copy opens first", inUse, copied, holds, back, false, act, 0, theCopyOfIt)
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
