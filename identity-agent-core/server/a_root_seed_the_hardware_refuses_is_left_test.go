package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// theHardwareRefuses has this device's hardware work and not open the root seeds in the
// files at paths, until it is told to open them.
func theHardwareRefuses(t *testing.T, paths ...string) (opensThem func()) {
	t.Helper()
	var mu sync.Mutex
	refused := map[[32]byte]bool{}
	for _, path := range paths {
		var envelope struct{ Wrap, Blob string }
		raw, err := os.ReadFile(path)
		if err = errors.Join(err, json.Unmarshal(raw, &envelope)); err != nil {
			t.Fatal(err)
		}
		blob, err := base64.StdEncoding.DecodeString(envelope.Blob)
		if err != nil || envelope.Wrap != (seedwraptest.Wrapper{}).Scheme() {
			t.Fatalf("%s is not under the hardware's key: %q %v", path, envelope.Wrap, err)
		}
		refused[sha256.Sum256(blob)] = true
	}
	back := secureenclave.UseSeedWrapper(seedwraptest.ThatRefuses{Wrapper: seedwraptest.Wrapper{Works: true}, Refuses: func(b []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		return refused[sha256.Sum256(b)]
	}})
	t.Cleanup(back)
	return func() {
		mu.Lock()
		defer mu.Unlock()
		clear(refused)
	}
}

// Damage has changed the seed in use, and the hardware does not open the copy while the
// recovery is cancelled, which another identity here keeps from being put back, or the
// device is reset. The copy is still there, and once the hardware opens it the next
// start has it in use.
func TestASeedTheHardwareRefusesIsStillThereAfterTheWayOut(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for way, c := range map[string]struct {
		at     string
		copied func(dir string) string
		asks   func(t *testing.T, s *CoreServer)
	}{
		"cancelled": {"put-back: no file written",
			func(dir string) string { return filepath.Join(keptBy(t, dir), "files", seedsFile) },
			func(t *testing.T, s *CoreServer) {
				if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
					t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
				}
			}},
		"reset": {"put-back: the database written",
			func(dir string) string { return whereTheSeedIsSetAside(t, dir) },
			func(t *testing.T, s *CoreServer) { resets(t, s, http.StatusOK) }},
	} {
		for inUse, bytesInUse := range map[string][]byte{isDamaged: []byte("damaged"), isAnother: anotherSeed, isMissing: nil, "refused too": nil} {
			t.Run(way+", the seed in use "+inUse, func(t *testing.T) {
				dir := diskOf(t, stops.at[c.at])
				copied, at := c.copied(dir), filepath.Join(dir, seedsFile)
				refused := []string{copied}
				switch {
				case bytesInUse != nil:
					writes(t, at, bytesInUse)
				case inUse == isMissing:
					if err := os.Remove(at); err != nil {
						t.Fatal(err)
					}
				default:
					refused = append(refused, at)
				}
				if way == "cancelled" { // whose key the copy makes
					db := theIdentityDatabase(t, dir)
					if _, err := db.Exec("UPDATE identity SET aid = 'EAnotherIdentityThanTheRestoredOne0000000000'"); err != nil {
						t.Fatal(err)
					}
					db.Close()
				}
				opensThem := theHardwareRefuses(t, refused...)
				s := r.startedOn(t, dir)
				if !s.aPutBackIsUnfinished() || !isThere(copied) {
					t.Fatalf("after the start: unfinished %t, the copy is there %t", s.aPutBackIsUnfinished(), isThere(copied))
				}
				if way == "reset" { // it may pass, so asking again is named, and the reset beside it
					said := s.lockState()
					if said.PutBackNeedsReset || !strings.Contains(said.PutBack, "start this Identity Agent again") || !strings.Contains(said.PutBack, "reset this device") {
						t.Errorf("the ways out are not named: %t %s", said.PutBackNeedsReset, said.PutBack)
					}
				}
				c.asks(t, s)
				if s.aPutBackIsUnfinished() || !isThere(copied) {
					t.Fatalf("after it: unfinished %t, the copy is there %t", s.aPutBackIsUnfinished(), isThere(copied))
				}
				nothingButTheSeedKeptIsHere(t, dir)
				s.Stop()
				s = r.startedOn(t, dir)
				if !isThere(copied) {
					t.Fatal("a start while the hardware refuses the copy removed it")
				}
				s.Stop()
				opensThem()
				r.startedOn(t, dir)
				holdsWhatWasIts(t, dir, its, "after the next start")
				left, _ := filepath.Glob(filepath.Join(dir, "recovery_sessions", "*", "in_use", "*", "*"))
				if inUse == isAnother && len(left) == 1 { // may be a seed, so it is set aside
					if now, err := os.ReadFile(left[0]); err != nil || isThere(copied) {
						t.Errorf("what was in use is not kept, or the copy is: %d bytes, %v", len(now), err)
					}
				} else if left, _ := os.ReadDir(filepath.Join(dir, "recovery_sessions")); inUse == isAnother || len(left) != 0 {
					t.Errorf("once it is in use %v is left", left)
				}
			})
		}
	}
}

// nothingButTheSeedKeptIsLeft is nothingOfTheRecoveryIsLeft, but for a root seed the
// device had and does not have in use.
func nothingButTheSeedKeptIsLeft(t *testing.T, s *CoreServer) {
	t.Helper()
	nothingButTheSeedKeptIsHere(t, s.DataDir)
	if held, err := s.DataStore.GetIdentity(); err != nil || held != nil {
		t.Errorf("it holds %+v, %v", held, err)
	}
}

func nothingButTheSeedKeptIsHere(t *testing.T, dir string) {
	t.Helper()
	for path := range whatIsKeptUnder(t, filepath.Join(dir, "recovery_sessions")) {
		if name := filepath.Base(path); name != "left.json" && name != filepath.Base(seedsFile) && path != whereTheSeedIsSetAside(t, dir) {
			t.Errorf("of the recovery %s is left", path)
		}
	}
}

// Damage is what is in the file: the bytes of the copy are damaged, and nothing sound is
// in use. The way out goes through, and the copy stays, since it is in nobody's way.
func TestADamagedCopyStaysWhereNothingSoundIsInUse(t *testing.T) {
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: the database written"])
	copied := whereTheSeedIsSetAside(t, dir)
	writes(t, copied, []byte("damaged"))
	writes(t, filepath.Join(dir, seedsFile), []byte("damaged too"))
	s := r.startedOn(t, dir)
	resets(t, s, http.StatusOK)
	if now, err := os.ReadFile(copied); err != nil || string(now) != "damaged" {
		t.Errorf("the copy is gone: %v", err)
	}
	// The device takes a recovery, which removes it.
	r.recoversByItsWords(t, s)
	if isThere(copied) {
		t.Error("a finished recovery leaves the copy")
	}
}

// The seed in use cannot be read while the recovery is cancelled, or a reset finds that
// the hardware refuses it, and the copy is damaged. Neither is removed, and a seed the
// hardware opens again is in use after the next start.
func TestASeedInUseThatCannotBeReadIsNotLostWithADamagedCopy(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	t.Run("cancelled", func(t *testing.T) {
		dir := diskOf(t, stops.at["put-back: no file written"])
		copied := filepath.Join(keptBy(t, dir), "files", seedsFile)
		writes(t, copied, []byte("damaged"))
		db := theIdentityDatabase(t, dir)
		if _, err := db.Exec("UPDATE identity SET aid = 'EAnotherIdentityThanTheRestoredOne0000000000'"); err != nil {
			t.Fatal(err)
		}
		db.Close()
		readable := cannotBeRead(t, filepath.Join(dir, seedsFile))
		s := r.startedOn(t, dir)
		if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
			t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
		}
		readable()
		if now, err := os.ReadFile(copied); err != nil || string(now) != "damaged" {
			t.Errorf("the copy is gone: %v", err)
		}
		holdsWhatWasIts(t, dir, its, "after the cancel") // here the words make the same seed
	})
	t.Run("reset", func(t *testing.T) {
		dir := diskOf(t, stops.at["put-back: the database written"])
		writes(t, whereTheSeedIsSetAside(t, dir), []byte("damaged"))
		opensIt := theHardwareRefuses(t, filepath.Join(dir, seedsFile))
		s := r.startedOn(t, dir)
		resets(t, s, http.StatusOK)
		if isThere(filepath.Join(dir, seedsFile)) {
			t.Error("the seed that does not open is still in use")
		}
		opensIt()
		if err := s.lock.sess.ChangeSecret(itsSecret, itsNextSecret); err != nil { // it follows this too
			t.Fatal(err)
		}
		s.Stop()
		r.startedOn(t, dir)
		holdsWhatWasIts(t, dir, its, "after the next start")
	})
}

// An older version ran in between and brought another identity with its seed. That seed
// is not touched, and neither is the sound copy of the one the device had: the cancel
// goes through, and the copy stays beside it, also at a start.
func TestTheEarlierSeedStaysBesideOneThatCameSince(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	at := filepath.Join(dir, seedsFile)
	writes(t, at, anotherSeed)
	theIdentityHeldIsMadeBy(t, dir, anotherSeed)
	copied := filepath.Join(keptBy(t, dir), "files", seedsFile)
	s := r.startedOn(t, dir)
	if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
		t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
	}
	for _, when := range []string{"after the cancel", "after the next start"} {
		if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, anotherSeed) {
			t.Errorf("%s the seed that came since is not in use: %v", when, err)
		}
		release := secureenclave.KeepTheGateKey(dir)
		kept, err := secureenclave.TheSeedAt(dir, copied)
		release()
		if err != nil || !bytes.Equal(kept, its) {
			t.Errorf("%s the copy of the earlier seed is not there: %v", when, err)
		}
		if s.aPutBackIsUnfinished() {
			t.Errorf("%s a put-back is unfinished", when)
		}
		s.Stop()
		s = r.startedOn(t, dir)
	}
	// It follows a change of the identity secret.
	if err := s.lock.sess.ChangeSecret(itsSecret, itsNextSecret); err != nil {
		t.Fatal(err)
	}
	release := secureenclave.KeepTheGateKey(dir)
	kept, err := secureenclave.TheSeedAt(dir, copied)
	release()
	if err != nil || !bytes.Equal(kept, its) {
		t.Errorf("after a change of the secret the copy does not open: %v", err)
	}
	// The device holds yet another identity, and its seed is damaged: the earlier one
	// does not take that place, where it would keep that identity's words out.
	inTheDatabase(t, s, "UPDATE identity SET aid = 'EAnIdentityThatCameLater00000000000000000000'")
	writes(t, at, []byte("damaged"))
	s.recoveryService().PutBackASeedThatWasLeft()
	if now, err := os.ReadFile(at); err != nil || string(now) != "damaged" || !isThere(copied) {
		t.Errorf("the earlier seed took the place of a later identity's, or is gone: %v", err)
	}
}

// Another identity came since, and the hardware refuses its seed, and the copy of the one
// the device had or not. A cancel leaves both where they are, also at the next start,
// where only the copy opens. Once the hardware opens everything the later identity signs.
func TestACancelLeavesTheSeedOfALaterIdentityInUse(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	for _, copyToo := range []bool{true, false} {
		dir := diskOf(t, stops.at["put-back: no file written"])
		at, copied := filepath.Join(dir, seedsFile), filepath.Join(keptBy(t, dir), "files", seedsFile)
		writes(t, at, anotherSeed)
		theIdentityHeldIsMadeBy(t, dir, anotherSeed)
		db := theIdentityDatabase(t, dir)
		if _, err := db.Exec("UPDATE identity SET aid = 'EAnotherIdentityThanTheRestoredOne0000000000'"); err != nil {
			t.Fatal(err)
		}
		db.Close()
		// It is sealed by a run of the later identity that knows of no recovery.
		sessions, away := filepath.Join(dir, "recovery_sessions"), filepath.Join(dir, "away")
		if err := os.Rename(sessions, away); err != nil {
			t.Fatal(err)
		}
		s := r.startedOn(t, dir)
		if _, err := secureenclave.LoadRootSeed(dir); err != nil {
			t.Fatal(err)
		}
		s.Stop()
		if err := errors.Join(os.RemoveAll(sessions), os.Rename(away, sessions)); err != nil {
			t.Fatal(err)
		}
		refused := []string{at}
		if copyToo {
			refused = append(refused, copied)
		}
		opensThem := theHardwareRefuses(t, refused...)
		s = r.startedOn(t, dir)
		if w := answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel"); w.Code != http.StatusOK {
			t.Fatalf("not cancelled: %d %s", w.Code, w.Body)
		}
		s.Stop()
		opensThem()
		opensThem = theHardwareRefuses(t, at) // the copy opens again
		s = r.startedOn(t, dir)
		s.Stop()
		opensThem()
		s = r.startedOn(t, dir)
		if now, err := secureenclave.LoadRootSeed(dir); err != nil || !bytes.Equal(now, anotherSeed) {
			t.Errorf("the copy refused %t: the later identity's seed is not in use: %v", copyToo, err)
		}
		release := secureenclave.KeepTheGateKey(dir)
		kept, err := secureenclave.TheSeedAt(dir, copied)
		release()
		if err != nil || !bytes.Equal(kept, its) {
			t.Errorf("the copy refused %t: the earlier seed is not kept: %v", copyToo, err)
		}
		s.Stop()
	}
}

// The seed in use came since, makes the key of the identity held and cannot be read
// while the device is reset. The kept one takes its place, and it is set aside, not
// written over.
func TestAResetSetsASeedAsideThatItCannotRead(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	at := filepath.Join(dir, seedsFile)
	writes(t, at, anotherSeed)
	theIdentityHeldIsMadeBy(t, dir, anotherSeed)
	aside := filepath.Join(keptBy(t, dir), "in_use", "1", filepath.Base(seedsFile))
	readable := cannotBeRead(t, at)
	s := r.startedOn(t, dir)
	resets(t, s, http.StatusOK)
	s.Stop()
	r.startedOn(t, dir)
	holdsWhatWasIts(t, dir, its, "after the reset")
	if err := os.Rename(aside, at); err != nil {
		t.Fatal(err)
	}
	readable()
	if now, err := os.ReadFile(at); err != nil || !bytes.Equal(now, anotherSeed) {
		t.Errorf("the seed that could not be read was not kept: %v", err)
	}
}

// The record is empty, no copy is kept and the seed in use cannot be read. No way out
// goes through, and every answer says so, and what does: that the seed is read again,
// or that the data is removed by hand.
func TestWhereNothingEndsAPutBackTheAnswersSayIt(t *testing.T) {
	r, _, stops := aRecoveryAbandonedAtEachStep(t)
	dir := diskOf(t, stops.at["put-back: no file written"])
	if err := errors.Join(os.Remove(filepath.Join(keptBy(t, dir), "files", seedsFile)),
		os.Truncate(filepath.Join(keptBy(t, dir), "record.json"), 0)); err != nil {
		t.Fatal(err)
	}
	readable := cannotBeRead(t, filepath.Join(dir, seedsFile))
	s := r.startedOn(t, dir)
	now := s.lockState()
	for name, said := range map[string]string{
		"the lock":   now.PutBack,
		"a refusal":  answers(s, http.MethodGet, "/api/contacts").Body.String(),
		"the reset":  resets(t, s, http.StatusConflict),
		"the cancel": answers(s, http.MethodPost, "/api/recovery/sessions/"+r.id+"/cancel").Body.String(),
	} {
		if !strings.Contains(said, "data by hand ends this") {
			t.Errorf("%s does not say what is left to do: %s", name, said)
		}
	}
	if now.PutBackNeedsReset || strings.Contains(now.PutBack, "After that it can be recovered") {
		t.Errorf("a reset is promised to help: %t %s", now.PutBackNeedsReset, now.PutBack)
	}
	readable()
	resets(t, s, http.StatusOK) // once it can be read, as it says
	if s.aPutBackIsUnfinished() {
		t.Error("the reset did not end it")
	}
}

func writes(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}
