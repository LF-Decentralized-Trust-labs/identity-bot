package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"identity-agent-core/agentbody"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// A request is answered 403 where its caller may not do this, and 503 with a
// reason code where that could not be read. Both refuse.

// notReadHere says rec is the answer to a request that could not be checked,
// saying says.
func notReadHere(t *testing.T, rec *httptest.ResponseRecorder, says string) {
	t.Helper()
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusServiceUnavailable || out["reason"] != "could_not_check" ||
		out["error"] != "not_checked" || !strings.Contains(out["detail"], says) {
		t.Errorf("answered %d %s, want 503 could_not_check saying %q", rec.Code, rec.Body, says)
	}
}

func refusedHere(t *testing.T, rec *httptest.ResponseRecorder, says string) {
	t.Helper()
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not_authorized") ||
		!strings.Contains(rec.Body.String(), says) {
		t.Errorf("answered %d %s, want 403 not_authorized saying %q", rec.Code, rec.Body, says)
	}
}

// noWitnessAnswers makes the next check of s's key log fail.
func noWitnessAnswers(s *CoreServer) {
	s.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return nil, errors.New("too few witnesses answered")
	}
	s.level.Lock()
	s.level.at, s.level.tried, s.level.err = time.Time{}, time.Time{}, nil
	s.level.Unlock()
}

// theCredentialsAway makes s's credentials unreadable until back is called.
func theCredentialsAway(t *testing.T, s *CoreServer) (back func()) {
	t.Helper()
	rename := func(from, to string) {
		if _, err := recordDB(t, s).Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Error(err)
		}
	}
	rename("credentials", "credentials_away")
	return func() { rename("credentials_away", "credentials") }
}

func unreadableFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Error(err)
	}
}

// answered is what w's route answers req, whose body ends only after
// meanwhile. The route never runs.
func (w *heldWorld) answered(t *testing.T, req *http.Request, meanwhile func()) *httptest.ResponseRecorder {
	t.Helper()
	w.ran = ""
	resetSeenSignatures(t)
	req.Body = &heldBody{Reader: strings.NewReader(heldText), meanwhile: meanwhile}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	if w.ran != "" {
		t.Error("the request ran")
	}
	return rec
}

func TestAMachineIsToldApartRefusedAndNotChecked(t *testing.T) {
	const route = "/api/controller/agent"
	t.Run("no witness answers", func(t *testing.T) {
		w := newControllerWorld(t)
		noWitnessAnswers(w.s)
		notReadHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "too few witnesses answered")
	})
	t.Run("the machines cannot be read", func(t *testing.T) {
		w := newControllerWorld(t)
		unreadableFile(t, (&controllerGrants{dataDir: w.s.DataDir}).path())
		notReadHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "which machines may act")
	})
	t.Run("its grant cannot be read", func(t *testing.T) {
		w := newControllerWorld(t)
		theCredentialsAway(t, w.s)
		notReadHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "could not be read")
	})
	// Let in, and what it asks then cannot be read: not that its grant ended.
	t.Run("the log of its grant cannot be read", func(t *testing.T) {
		w := newControllerWorld(t)
		if _, err := recordDB(t, w.s).Exec(`ALTER TABLE credential_registries RENAME TO registries_away`); err != nil {
			t.Fatal(err)
		}
		notReadHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "could not be read")
	})
	// What is on record here answers, whether or not the witnesses do.
	t.Run("removed, and no witness answers", func(t *testing.T) {
		w := newControllerWorld(t)
		if err := w.s.revokeController(w.ctlAID); err != nil {
			t.Fatal(err)
		}
		noWitnessAnswers(w.s)
		refusedHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "not authorised")
	})
	t.Run("listed with a withdrawn grant, and no witness answers", func(t *testing.T) {
		w := newControllerWorld(t)
		g, _, _ := w.s.controllers().Get(w.ctlAID)
		if err := w.s.DataStore.UpdateCredentialStatus(g.CredentialSAID, "revoked"); err != nil {
			t.Fatal(err)
		}
		noWitnessAnswers(w.s)
		refusedHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "withdrawn")
	})
	// A new grant may wait for it, so it is not told that its grant is withdrawn.
	t.Run("marked as waiting with a withdrawn grant, and what waits cannot be read", func(t *testing.T) {
		w := newControllerWorld(t)
		g, _, _ := w.s.controllers().Get(w.ctlAID)
		if err := w.s.DataStore.UpdateCredentialStatus(g.CredentialSAID, "revoked"); err != nil {
			t.Fatal(err)
		}
		g.CredentialSAID, g.CredentialPending = "", true
		if err := w.s.controllers().Put(g); err != nil {
			t.Fatal(err)
		}
		refusedHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "withdrawn")
		if err := w.s.DataStore.SavePendingIssuance("of-another", "{broken"); err != nil {
			t.Fatal(err)
		}
		rec := throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route)
		notReadHere(t, rec, "still waits could not be read")
		if strings.Contains(rec.Body.String(), "withdrawn") {
			t.Errorf("it is told both: %s", rec.Body)
		}
	})
}

// A caller that did not sign as the machine it names is answered alike
// whichever machine that is, and is not told what only the machine is.
func TestAStrangerLearnsNothingFromWhatCouldNotBeChecked(t *testing.T) {
	stranger, _ := aMachineNobodyGranted(t, 0x6C)
	for name, c := range map[string]struct {
		breaks func(*testing.T, *CoreServer)
		status int
	}{
		"no witness answers":          {func(_ *testing.T, s *CoreServer) { noWitnessAnswers(s) }, http.StatusForbidden},
		"the grants cannot be read":   {func(t *testing.T, s *CoreServer) { theCredentialsAway(t, s) }, http.StatusForbidden},
		"the machines cannot be read": {func(t *testing.T, s *CoreServer) { unreadableFile(t, (&controllerGrants{dataDir: s.DataDir}).path()) }, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			w := newControllerWorld(t)
			notTheirs := theSeedOfGrantFor(42)
			c.breaks(t, w.s)
			listed := throughTheGate(t, w.s, w.ctlAID, notTheirs, "/api/identity")
			other := throughTheGate(t, w.s, stranger, notTheirs, "/api/identity")
			if listed.Code != c.status {
				t.Errorf("answered %d %s, want %d", listed.Code, listed.Body, c.status)
			}
			if listed.Code != other.Code || listed.Body.String() != other.Body.String() ||
				!reflect.DeepEqual(listed.Header(), other.Header()) {
				t.Errorf("naming an authorised machine: %d %s\nnaming another: %d %s", listed.Code, listed.Body, other.Code, other.Body)
			}
			if c.status == http.StatusForbidden && strings.Contains(listed.Body.String(), "could") {
				t.Errorf("a stranger was told that something could not be checked: %s", listed.Body)
			}
		})
	}
}

// While a body arrives: what ended is refused, and what could not be read again
// is not taken for an end. Neither runs.
func TestWhatCannotBeReadAgainIsNotTakenForAnEnd(t *testing.T) {
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		rec := w.answered(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), func() { noWitnessAnswers(w.s) })
		notReadHere(t, rec, "too few witnesses answered")
		if strings.Contains(rec.Body.String(), "ended") {
			t.Errorf("told that it ended: %s", rec.Body)
		}
	})
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		refusedHere(t, w.answered(t, form(w.byMachine(t, w.ctlAID, w.ctlSeed)), func() {
			if err := w.s.revokeController(w.ctlAID); err != nil {
				t.Error(err)
			}
		}), "authoris")
	})
	inEachForm(t, func(t *testing.T, w *heldWorld, form func(*http.Request) *http.Request) {
		notReadHere(t, w.answered(t, form(w.byOwner(t)), func() {
			unreadableFile(t, filepath.Join(w.s.DataDir, ownerAuthorityFile))
		}), "owner authority record")
		// Unreadable before the owner proved anything: the refusal everybody gets.
		rec := w.answered(t, form(w.byOwner(t)), nil)
		refusedHere(t, rec, "this endpoint is for the owner")
		if strings.Contains(rec.Body.String(), "could_not_check") {
			t.Errorf("an unproven caller was told: %s", rec.Body)
		}
	})
}

// An app whose key signed is told that its credentials could not be read, and
// whoever only names its key gets the refusal they always got.
func TestAnAppIsToldApartRefusedAndNotChecked(t *testing.T) {
	w := newAnAppWorld(t)
	for _, signs := range []bool{true, false} {
		req := w.signedAsTheApp(t, http.MethodPost, talkPath, `{"to":"Eagent1","body":"hi","nonce":"n"}`)
		if !signs {
			req.Header.Set(agentbody.HeaderNonce, "app-nonce-of-another-request")
		}
		var back func()
		req.Body = &heldBody{Reader: strings.NewReader(`{"to":"Eagent1","body":"hi","nonce":"n"}`),
			meanwhile: func() { back = theCredentialsAway(t, w.cw.s) }}
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, req)
		back()
		if *w.served != 0 {
			t.Fatal("the request was served")
		}
		if signs {
			notReadHere(t, rec, "could not be read")
		} else {
			refusedHere(t, rec, "no longer the body of any app")
			if strings.Contains(rec.Body.String(), "could not") {
				t.Errorf("a caller that did not sign was told: %s", rec.Body)
			}
		}
	}
}

// theLogsUnreadable makes the logs that show the credentials of this schema
// unreadable until back is called.
func theLogsUnreadable(t *testing.T, s *CoreServer, schema string) (back func()) {
	t.Helper()
	do := func(sql string, with ...any) {
		if _, err := recordDB(t, s).Exec(sql, with...); err != nil {
			t.Error(err)
		}
	}
	do(`CREATE TABLE tel_kept AS SELECT rowid AS id, raw_b64 FROM credential_tel_events`)
	do(`UPDATE credential_tel_events SET raw_b64 = 'AAAA' WHERE acdc_said IN (SELECT said FROM credentials WHERE schema_said = ?)`, schema)
	s.logsShowed.forget()
	return func() {
		do(`UPDATE credential_tel_events SET raw_b64 = (SELECT raw_b64 FROM tel_kept WHERE id = credential_tel_events.rowid)`)
		do(`DROP TABLE tel_kept`)
		s.logsShowed.forget()
	}
}

// An application's grant and key count only where a log shows them issued. A log
// that cannot be read is no answer to that, and only the application whose key
// signed is told so.
func TestAnAppWhoseLogCannotBeReadIsToldSo(t *testing.T) {
	w := newAnAppWorld(t)
	for name, of := range map[string]struct{ schema, stranger string }{
		"its grant": {schemas.AppGrant.Schema.SAID, "holds no App Grant in force"},
		"its key":   {schemas.AppBody.Schema.SAID, "no longer the body of any app"},
	} {
		for _, signs := range []bool{true, false} {
			req := w.signedAsTheApp(t, http.MethodPost, talkPath, `{"to":"Eagent1","body":"hi","nonce":"n"}`)
			if !signs {
				req.Header.Set(agentbody.HeaderNonce, "app-nonce-of-another-request")
			}
			var back func()
			req.Body = &heldBody{Reader: strings.NewReader(`{"to":"Eagent1","body":"hi","nonce":"n"}`),
				meanwhile: func() { back = theLogsUnreadable(t, w.cw.s, of.schema) }}
			rec := httptest.NewRecorder()
			w.h.ServeHTTP(rec, req)
			back()
			if *w.served != 0 {
				t.Fatalf("%s: the request was served", name)
			}
			if signs {
				notReadHere(t, rec, "could not be read")
			} else {
				refusedHere(t, rec, of.stranger)
				if strings.Contains(rec.Body.String(), "could not") {
					t.Errorf("%s: a caller that did not sign was told: %s", name, rec.Body)
				}
			}
		}
	}
	key := newBrowsersKey(t)
	w.signedIn(t, "Eann", key, time.Hour)
	rec := w.say(t, aSpokenRequest{who: "Eann", key: key, words: "hello"})
	if rec.Code != http.StatusOK || *w.served != 1 {
		t.Errorf("once the logs can be read: %d %s", rec.Code, rec.Body)
	}
}
