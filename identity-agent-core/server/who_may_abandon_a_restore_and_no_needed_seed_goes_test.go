package server

import (
	"crypto/ed25519"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
)

// Two rules at once: only the owner ends a restore that has begun, and no root seed
// goes that is needed. Damage changed the seed in use, so the copy the restore kept is
// the only sound one. Before the seed is put back, part-way and after it, a machine
// authorised to act for the owner and somebody who is not signed in are refused
// whatever would end the restore, and change nothing. The owner is answered. While the
// hardware refuses the copy nobody's request makes it go, the owner's neither, and once
// it opens the owner's abandon has it in use.
func TestOnlyTheOwnerAbandonsARestoreAndNobodyMakesANeededSeedGo(t *testing.T) {
	r, its, stops := aRecoveryAbandonedAtEachStep(t)
	kept := func(t *testing.T, dir string) string { return filepath.Join(keptBy(t, dir), "files", seedsFile) }
	for _, c := range []struct {
		at     string
		copied func(t *testing.T, dir string) string
	}{
		{beforeTheAbandon, kept},
		{"put-back: no file written", kept},
		{"put-back: the seed written", kept},
		{"put-back: the seed written and its copy set aside", whereTheSeedIsSetAside},
		{"put-back: the database written", whereTheSeedIsSetAside},
	} {
		t.Run(c.at, func(t *testing.T) {
			if stops.at[c.at] == "" {
				t.Fatalf("the device never stopped there, but at %q", stops.points)
			}
			dir := diskOf(t, stops.at[c.at])
			copied := c.copied(t, dir)
			writes(t, filepath.Join(dir, seedsFile), []byte("damaged"))
			opensThem := theHardwareRefuses(t, copied)
			s := r.startedOn(t, dir)
			if begun := c.at != beforeTheAbandon; s.aPutBackIsUnfinished() != begun {
				t.Fatalf("its put-back is unfinished %t, not %t", !begun, begun)
			}
			others := othersWhoAsk(t, s, r.id)

			others.areRefused(t, "while the hardware refuses the copy")
			for _, way := range []string{tryAgain, cancelIt} {
				if code, said := r.asks(t, s, way); code == http.StatusOK || code == http.StatusForbidden {
					t.Errorf("the owner's %q, with the only sound seed not to be opened, answers %d %s", way, code, said)
				}
				if !isThere(copied) {
					t.Fatalf("the owner's %q made the only sound seed go", way)
				}
			}
			others.areRefused(t, "after the owner asked")

			// The seed is put back while the others ask, too.
			opensThem()
			svc := s.recoveryService()
			hold, during := svc.HoldTheLists, 0
			svc.HoldTheLists = func() func() {
				during++
				others.areRefused(t, "as it is put back")
				return hold()
			}
			if code, said := r.asks(t, s, tryAgain); code != http.StatusOK {
				t.Fatalf("the owner's abandon answers %d %s", code, said)
			}
			svc.HoldTheLists = hold
			if c.at == beforeTheAbandon && during == 0 {
				t.Error("nobody asked as it was put back")
			}
			holdsWhatWasIts(t, dir, its, "after the owner's abandon")
			nothingOfTheRecoveryIsLeft(t, s)

			others.areRefused(t, "after it")
			for _, way := range theWaysOutOfAPutBack { // the reset last: it goes through, and leaves the seed
				if code, said := r.asks(t, s, way); (code == http.StatusOK) != (way == resetIt) {
					t.Errorf("after it the owner's %q answers %d %s", way, code, said)
				}
				holdsWhatWasIts(t, dir, its, "after it, and the owner's "+way)
			}
		})
	}
}

// thoseWhoAsk are those who may not end the restore on s: a machine its owner
// authorised, and somebody who is not signed in.
type thoseWhoAsk struct {
	s       *CoreServer
	id      string
	request map[string]func(t *testing.T, method, path string) *http.Request
}

func othersWhoAsk(t *testing.T, s *CoreServer, id string) thoseWhoAsk {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	seed[5] = 9
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	laptop := iacrypto.NonTransferableAIDQB64(pub)
	if _, err := s.controllers().Grant(ControllerGrant{ControllerAID: laptop, PublicKey: iacrypto.VerkeyQB64(pub),
		Label: "laptop", Grade: GradeEnrolled}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return thoseWhoAsk{s: s, id: id, request: map[string]func(*testing.T, string, string) *http.Request{
		aMachineOfTheOwners: func(t *testing.T, method, path string) *http.Request {
			return aRequestSignedBy(t, s.thisIdentityAgentsIdentifier(), "", laptop, method, path, "", seed, true)
		},
		"somebody not signed in": func(_ *testing.T, method, path string) *http.Request { return remote(method, path, "") },
	}}
}

const aMachineOfTheOwners = "a machine the owner authorised"

// areRefused has each of them ask for everything that would end the restore, and fails
// where one is not refused for who they are, or anything kept or in use changes.
func (o thoseWhoAsk) areRefused(t *testing.T, when string) {
	t.Helper()
	held, err := o.s.DataStore.GetIdentity()
	if err != nil {
		t.Error(err)
	}
	was := o.whatIsHere(t)
	for who, asks := range o.request {
		for _, path := range []string{"/api/recovery/sessions/" + o.id + "/abandon", "/api/recovery/sessions/" + o.id + "/cancel", "/api/reset"} {
			w := httptest.NewRecorder()
			o.s.buildRouter().ServeHTTP(w, asks(t, http.MethodPost, path))
			if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
				t.Errorf("%s, %s is answered %d %s by %s", when, who, w.Code, w.Body, path)
			}
			// With the identity here the machine is known, so the owner-only list refuses it.
			if who == aMachineOfTheOwners && held != nil && (w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), reasonOwnerOnly)) {
				t.Errorf("%s, %s is refused by %s with %d %s, not as %s", when, who, path, w.Code, w.Body, reasonOwnerOnly)
			}
		}
	}
	if now := o.whatIsHere(t); !maps.Equal(now, was) {
		t.Errorf("%s, those who were refused changed what is kept or in use", when)
	}
}

// whatIsHere is all that is kept for a recovery, and the root seed in use.
func (o thoseWhoAsk) whatIsHere(t *testing.T) map[string]string {
	t.Helper()
	here := map[string]string{}
	if kept := filepath.Join(o.s.DataDir, "recovery_sessions"); isThere(kept) {
		here = whatIsKeptUnder(t, kept)
	}
	raw, err := os.ReadFile(filepath.Join(o.s.DataDir, seedsFile))
	if err != nil && !os.IsNotExist(err) {
		t.Error(err)
	}
	here[seedsFile] = string(raw)
	return here
}
