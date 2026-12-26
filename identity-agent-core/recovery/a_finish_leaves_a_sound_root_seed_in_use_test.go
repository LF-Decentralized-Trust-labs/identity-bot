package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

func nobodyMayRead(t *testing.T, path string) (readable func()) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a file or folder nobody may read cannot be made here")
	}
	was, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	readable = func() { _ = os.Chmod(path, was.Mode().Perm()) }
	t.Cleanup(readable)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	return readable
}

func writes(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, body, 0o600)); err != nil {
		t.Fatal(err)
	}
}

// The device had the root seed of the identity it recovers, and the recovery waits for its
// receipts. Whatever becomes of the seed in use meanwhile, the recovery finishes. All that
// was kept goes where the seed in use is sound or a sound copy took its place, which may be
// one another recovery kept. Where the copy cannot be read, it stays, and is in use at a
// later start.
func TestAFinishLeavesASoundRootSeedInUse(t *testing.T) {
	first := aDeviceToRecoverOnto(t)
	if err := first.activates(first.begins(t)); err != nil {
		t.Fatal(err)
	}
	seed, err := secureenclave.LoadRootSeed(first.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, how := range []string{"sound", "damaged", "damaged, and another kept it", "damaged, and the copy cannot be read"} {
		t.Run(how, func(t *testing.T) {
			d := aDeviceToRecoverOnto(t)
			if _, err := secureenclave.StoreIdentityRootSeed(d.dir, seed); err != nil {
				t.Fatal(err)
			}
			id := d.stopsAt(t, 6)
			kept := d.svc.beforeDir(id)
			copied := theCopyKept(kept, whereTheSeedIsKept)
			another := d.svc.beforeDir("00000000-0000-4000-8000-000000000001")
			readable := func() {}
			if how != "sound" {
				writes(t, filepath.Join(d.dir, theSeedsFile), []byte("damaged"))
			}
			switch how {
			case "damaged, and another kept it":
				if err := os.MkdirAll(filepath.Join(another, filepath.Dir(whereTheSeedIsKept)), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(copied, filepath.Join(another, whereTheSeedIsKept)); err != nil {
					t.Fatal(err)
				}
			case "damaged, and the copy cannot be read":
				readable = nobodyMayRead(t, copied)
			}
			d.starts(t)
			if err := d.activates(id); err != nil {
				t.Fatalf("the recovery does not finish: %v", err)
			}
			if how == "damaged, and the copy cannot be read" {
				if err := d.svc.ForgetWhatAFinishedRestoreKept(id); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(copied); err != nil {
					t.Fatalf("the copy is gone: %v", err)
				}
				readable()
				d.starts(t)
				d.svc.PutBackASeedThatWasLeft()
			}
			if now, err := secureenclave.LoadRootSeed(d.dir); err != nil || !bytes.Equal(now, seed) {
				t.Errorf("the seed in use is not the identity's: %v", err)
			}
			for _, dir := range []string{kept, another} {
				if _, err := os.Lstat(dir); !os.IsNotExist(err) {
					t.Errorf("%s stays: %v", filepath.Base(dir), err)
				}
			}
		})
	}
}

// A folder that cannot be read is not taken for an empty one: a root seed that was set
// aside in it stays, with what says so, and is in use again once the folder is read.
func TestAFolderOfSeedsThatCannotBeReadIsNotAnEmptyOne(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, 64)
	for _, name := range []string{whereSeedsAreSetAside, "."} {
		t.Run(name, func(t *testing.T) {
			d := &aDevice{dir: t.TempDir()}
			d.opens(t)
			dir := d.svc.beforeDir("00000000-0000-4000-8000-000000000001")
			writes(t, filepath.Join(dir, whereSeedsAreSetAside, "1", filepath.Base(theSeedsFile)), seed)
			writes(t, whereItIsSaidWhatIsLeft(dir), []byte(`{"seed_before":"`+seedMark(seed)+`"}`))
			readable := nobodyMayRead(t, filepath.Join(dir, name))
			d.svc.PutBackASeedThatWasLeft()
			readable()
			d.svc.PutBackASeedThatWasLeft()
			if now, err := secureenclave.LoadRootSeed(d.dir); err != nil || !bytes.Equal(now, seed) {
				t.Errorf("the seed set aside is not in use: %v", err)
			}
		})
	}
}

// Two recoveries wrote the same root seed, and the second kept it as the one the device
// had. Where the first takes it away and that cannot be written down, it stays in use; and
// once it is taken away the second does not bring it back.
func TestASeedIsTakenAwayOnlyOnceThatIsWritten(t *testing.T) {
	wrote := bytes.Repeat([]byte{8}, 64)
	const one, two = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b"
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	for id, before := range map[string]string{one: "", two: seedMark(wrote)} {
		kept := &whatTheImportReplaced{Created: []string{theSeedsFile}}
		if id == two {
			kept = &whatTheImportReplaced{Existed: []string{theSeedsFile}}
			writes(t, filepath.Join(d.svc.beforeDir(id), whereTheSeedIsKept), wrote)
		}
		rec := &sessionRecord{Session: Session{ID: id, State: SessionActivating, Stage: StageWritten, FreshMachine: true, IdentityAID: testRecoveryAID,
			PuttingBack: AbandonedByAnOwner}, Wrote: &whatTheRestoreWrote{Seed: seedMark(wrote)}, SeedBefore: before}
		if err := errors.Join(os.MkdirAll(d.svc.beforeDir(id), 0o700), d.svc.writeSession(rec), kept.writeTo(d.svc.beforeDir(id))); err != nil {
			t.Fatal(err)
		}
	}
	inUse := filepath.Join(d.dir, theSeedsFile)
	writes(t, inUse, wrote)
	d.starts(t)

	// A folder where the second one's session goes, as a disk that takes no write.
	session := filepath.Join(d.svc.sessionsDir(), two+".json")
	said, err := os.ReadFile(session)
	if err := errors.Join(err, os.Remove(session), os.Mkdir(session, 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := d.svc.Abandon(one); err == nil {
		t.Error("abandoned, and that the seed is taken away is not written")
	}
	if _, err := os.Lstat(inUse); err != nil {
		t.Errorf("the seed is taken away, and that is not written: %v", err)
	}
	if err := errors.Join(os.Remove(session), os.WriteFile(session, said, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := d.svc.Abandon(one); err != nil {
		t.Fatal(err)
	}
	d.starts(t)
	if err := d.svc.Abandon(two); err != nil {
		t.Fatal(err)
	}
	d.starts(t)
	d.svc.PutBackASeedThatWasLeft()
	if _, err := os.Lstat(inUse); !os.IsNotExist(err) {
		t.Errorf("the seed that was taken away is in use again: %v", err)
	}
}

// A session that has ended left the root seed the device had. A later start does not put it
// in use where the one in use came since, though the hardware refuses that now, nor where
// the device held another identity then.
func TestWhatCameSinceStaysInUseAtAStart(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	refuses := map[string]bool{theOneInUse: true}
	t.Cleanup(secureenclave.UseSeedWrapper(aMoodyWrapper{seedwraptest.Wrapper{Works: true}, refuses}))
	had := bytes.Repeat([]byte{7}, 64)
	refused := aSealedSeed(t, bytes.Repeat([]byte{9}, 64), theOneInUse)
	for name, is := range map[string]struct {
		left        whatIsLeftOfASession
		inUse, want []byte
	}{
		"it came since":                    {whatIsLeftOfASession{SeedBefore: seedMark(had), NotShown: "another"}, refused, refused},
		"another identity was held then":   {whatIsLeftOfASession{SeedBefore: seedMark(had), Held: "EAnotherOne"}, nil, nil},
		"nothing came and nobody was held": {whatIsLeftOfASession{SeedBefore: seedMark(had)}, nil, had},
	} {
		t.Run(name, func(t *testing.T) {
			d := &aDevice{dir: t.TempDir()}
			d.opens(t)
			dir := d.svc.beforeDir("00000000-0000-4000-8000-000000000001")
			copied, inUse := filepath.Join(dir, whereTheSeedIsKept), filepath.Join(d.dir, theSeedsFile)
			writes(t, copied, had)
			says, err := json.Marshal(is.left)
			if err != nil {
				t.Fatal(err)
			}
			writes(t, whereItIsSaidWhatIsLeft(dir), says)
			if is.inUse != nil {
				writes(t, inUse, is.inUse)
			}
			d.svc.PutBackASeedThatWasLeft()
			now, err := os.ReadFile(inUse)
			if err != nil && !os.IsNotExist(err) || !bytes.Equal(now, is.want) {
				t.Errorf("the seed in use is not the one that is to be: %v", err)
			}
			if _, err := os.Lstat(copied); (err == nil) == bytes.Equal(is.want, had) {
				t.Errorf("the copy: %v", err)
			}
		})
	}
}
