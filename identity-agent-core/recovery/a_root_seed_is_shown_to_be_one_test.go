package recovery

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A seed is shown to be one by any key of the identity's log, made at that key's own
// place in it: also by one from before a rotation, and where the record of the
// identity names no key it makes.
func TestASeedIsShownByAKeyAtItsPlaceInTheLog(t *testing.T) {
	seed, other := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, 64)
	key := func(seed []byte, generation int) string {
		from, err := backup.OwnKeyPath{}.SigningSeed(seed, generation)
		if err != nil {
			t.Fatal(err)
		}
		return NormalizePublicKeyB64(ed25519.NewKeyFromSeed(from).Public().(ed25519.PublicKey))
	}
	event := func(kind, key string) store.EventRecord {
		return store.EventRecord{EventType: kind, EventJSON: fmt.Sprintf(`{"t":%q,"k":[%q]}`, kind, key)}
	}
	for name, c := range map[string]struct {
		id     store.IdentityState
		events []store.EventRecord
		shown  bool
	}{
		"the key in force":                       {id: store.IdentityState{PublicKey: key(seed, 0)}, shown: true},
		"the key in force after a rotation":      {id: store.IdentityState{PublicKey: key(seed, 1), KeyGeneration: 1}, shown: true},
		"another key in force":                   {id: store.IdentityState{PublicKey: key(other, 0)}},
		"its key at another place":               {id: store.IdentityState{PublicKey: key(seed, 1)}},
		"rotated to a key another device holds":  {store.IdentityState{PublicKey: key(other, 0), KeyGeneration: 1}, []store.EventRecord{event("icp", key(seed, 0)), event("ixn", ""), event("rot", key(other, 0))}, true},
		"rotated to its own by the log alone":    {store.IdentityState{PublicKey: key(other, 0)}, []store.EventRecord{event("icp", key(other, 0)), event("ixn", ""), event("rot", key(seed, 1))}, true},
		"a log of which it makes nothing at all": {store.IdentityState{PublicKey: key(other, 0)}, []store.EventRecord{event("icp", key(other, 0)), event("rot", key(other, 1))}, false},
	} {
		if makesAKeyOf(&c.id, c.events, seed) != c.shown {
			t.Errorf("%s: shown %t", name, !c.shown)
		}
	}
}

// What a device whose recovery is put back holds: which seed in use is shown to be
// one, and which copy is the seed it had.
func TestWhichRootSeedIsShownToBeOne(t *testing.T) {
	own, written, other := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, 64), bytes.Repeat([]byte{9}, 64)
	const id = "00000000-0000-4000-8000-000000000001"
	for name, c := range map[string]struct {
		inUse, copied []byte
		aside         bool
		change        func(rec *sessionRecord)
		shown, sound  bool
	}{
		"its own, and the copy":                     {own, own, true, nil, true, true},
		"its own, and the copy opens as another":    {own, other, true, nil, true, false},
		"the recovery's":                            {written, own, false, nil, true, true},
		"another":                                   {other, own, false, nil, false, true},
		"half of its own":                           {own[:32], own, true, nil, false, true},
		"an approved one, before that was recorded": {other, own, false, func(rec *sessionRecord) { rec.Wrote, rec.SeedBefore = nil, "" }, true, true},
		"and once its own was put back":             {other, own, true, func(rec *sessionRecord) { rec.Wrote, rec.SeedBefore = nil, "" }, false, true},
		"one by the words, before that was recorded": {other, own, false, func(rec *sessionRecord) {
			rec.Wrote, rec.SeedBefore, rec.Session.ApprovedTip = nil, "", ""
		}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			d := &aDevice{dir: t.TempDir()}
			d.opens(t)
			rec := &sessionRecord{Session: Session{ID: id, State: SessionActivating, FreshMachine: true, IdentityAID: testRecoveryAID,
				ApprovedTip: "Etip"}, Wrote: &whatTheRestoreWrote{Seed: seedMark(written)}, SeedBefore: seedMark(own)}
			if c.change != nil {
				c.change(rec)
			}
			d.svc.sessions[id] = rec
			copied := filepath.Join(d.svc.beforeDir(id), whereTheSeedIsKept)
			if c.aside {
				copied, _ = theSeedSetAside(d.svc.beforeDir(id))
			}
			for path, seed := range map[string][]byte{filepath.Join(d.dir, theSeedsFile): c.inUse, copied: c.copied} {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, seed, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// Before a use seals the file, and after.
			for range 2 {
				if h := d.svc.theSeedsHere(rec); h.shown() != c.shown || (h.kept == nil) != c.sound {
					t.Errorf("shown %t, the copy sound: %v", h.shown(), h.kept)
				}
				if now, err := secureenclave.LoadRootSeed(d.dir); err != nil || !bytes.Equal(now, c.inUse) {
					t.Fatal(err)
				}
			}
		})
	}
}

// Once a put-back has begun, a damaged record of what was replaced does not say that
// nothing goes any more: the next start puts back what the copies tell, and the
// identity database may be among it.
func TestAPutBackWithoutItsRecordMayStillTakeOtherLogsAway(t *testing.T) {
	for code, waits := range map[string]bool{"": false, AbandonedByAnOwner: true} {
		d := &aDevice{dir: t.TempDir()}
		d.opens(t)
		d.svc.sessions["one"] = &sessionRecord{Session: Session{ID: "one", State: SessionActivating, FreshMachine: true, PuttingBack: code}}
		if err := os.MkdirAll(d.svc.beforeDir("one"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d.svc.beforeDir("one"), "record.json"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := d.svc.MayBePutBack(); got != waits {
			t.Errorf("put back %q: it waits %t", code, got)
		}
	}
}

// A root seed that was left goes back where none is in use, and not while a recovery
// that has begun may have taken it away.
func TestASeedLeftGoesBackOnlyWhereNoRecoveryIsUnderWay(t *testing.T) {
	d := &aDevice{dir: t.TempDir()}
	d.opens(t)
	own := bytes.Repeat([]byte{7}, 64)
	dir := d.svc.beforeDir("00000000-0000-4000-8000-000000000001")
	for path, body := range map[string][]byte{filepath.Join(dir, whereTheSeedIsKept): own,
		whereItIsSaidWhatIsLeft(dir): []byte(`{"seed_before":"` + seedMark(own) + `"}`)} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d.svc.sessions["two"] = &sessionRecord{Session: Session{ID: "two", State: SessionActivating}}
	d.svc.PutBackASeedThatWasLeft()
	if secureenclave.ARootSeedIsStored(d.dir) {
		t.Error("it went back beside a recovery that has begun")
	}
	delete(d.svc.sessions, "two")
	// A stop in between left the session's own file: the session ends first.
	session := filepath.Join(d.svc.sessionsDir(), "00000000-0000-4000-8000-000000000001.json")
	if err := os.WriteFile(session, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.svc.PutBackASeedThatWasLeft()
	if secureenclave.ARootSeedIsStored(d.dir) {
		t.Error("it went back before its session ended")
	}
	if err := os.Remove(session); err != nil {
		t.Fatal(err)
	}
	d.svc.PutBackASeedThatWasLeft()
	if now, err := secureenclave.LoadRootSeed(d.dir); err != nil || !bytes.Equal(now, own) {
		t.Errorf("it is not in use: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("its folder is left: %v", err)
	}
}

// The folder of what is back cannot be searched, so whether the copy of the root seed
// is there cannot be told now. Nothing is said to be lost, the abandon and the reset
// wait, and once it can be told the seed goes back.
func TestACopyThatCannotBeLookedForIsNotLost(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder nobody may search cannot be made here")
	}
	own := bytes.Repeat([]byte{7}, 64)
	const id = "00000000-0000-4000-8000-000000000001"
	for way, ends := range map[string]func(s *Service) error{
		"abandoned": func(s *Service) error { return s.Abandon(id) },
		"reset":     func(s *Service) error { return s.EndAtAReset(id, func() error { return nil }) },
	} {
		for name, inUse := range map[string][]byte{"other bytes": bytes.Repeat([]byte{9}, 64), "damaged": []byte("x")} {
			t.Run(way+", in use "+name, func(t *testing.T) {
				d := &aDevice{dir: t.TempDir()}
				d.opens(t)
				rec := &sessionRecord{Session: Session{ID: id, State: SessionActivating, Stage: StageWritten, FreshMachine: true,
					IdentityAID: testRecoveryAID, PuttingBack: AbandonedByAnOwner}, Wrote: &whatTheRestoreWrote{Seed: seedMark(own)}, SeedBefore: seedMark(own)}
				d.svc.sessions[id] = rec
				at, _ := theSeedSetAside(d.svc.beforeDir(id))
				inUseAt := filepath.Join(d.dir, theSeedsFile)
				for path, body := range map[string][]byte{at: own, inUseAt: inUse} {
					if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, body, 0o600)); err != nil {
						t.Fatal(err)
					}
				}
				if err := errors.Join(d.svc.writeSession(rec), (&whatTheImportReplaced{}).writeTo(d.svc.beforeDir(id)),
					os.Chmod(filepath.Dir(at), 0)); err != nil {
					t.Fatal(err)
				}
				err := ends(d.svc)
				_, gone := os.Stat(inUseAt)
				if errChmod := os.Chmod(filepath.Dir(at), 0o700); errChmod != nil {
					t.Fatal(errChmod)
				}
				if err == nil || strings.Contains(err.Error(), eraseItsData) || gone != nil || len(d.svc.sessions) != 1 {
					t.Errorf("it is taken for lost: %v; the seed in use: %v; sessions %d", err, gone, len(d.svc.sessions))
				}
				d.starts(t)
				err = d.svc.Abandon(id)
				if now, e := secureenclave.LoadRootSeed(d.dir); err != nil || e != nil || !bytes.Equal(now, own) {
					t.Errorf("once it can be told its seed is not back: %v, %v", err, e)
				}
			})
		}
	}
}
