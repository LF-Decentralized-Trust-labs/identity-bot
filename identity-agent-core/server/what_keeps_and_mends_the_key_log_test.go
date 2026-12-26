package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"identity-agent-core/internal/coretypes"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// signaturesACallerSends are one that is none, and one well formed that the
// caller's own key made.
func signaturesACallerSends(t *testing.T, w *controllerWorld) map[string]string {
	t.Helper()
	own, err := signEventBytes([]byte("anything"), w.ctlSeed)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"none": "nonsense", "the caller's own": own}
}

// A signature sent with a request to issue, or to add an interaction, is not
// kept, whoever sends it: the event is kept with the one the engine checked, the
// key log verifies to its end, and what is issued next counts.
func TestASignatureACallerSendsIsNeverKept(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	own := s.OwnerRootAID()
	employee := func(sig string) map[string]any {
		return map[string]any{"schema_said": schemas.EmployeeAuthorization.SAID, "holder_aid": "Eholder",
			"claims": claimsOfASchema(t, schemas.EmployeeAuthorization), "cesr_signature": sig}
	}
	for kind, sig := range signaturesACallerSends(t, w) {
		for _, c := range []struct {
			who  whoAsks
			path string
			body any
		}{
			{theOwnerAndAComputer[1], "/api/credential/issue", employee(sig)},
			{theOwnerAndAComputer[0], "/api/credential/issue", employee(sig)},
			{theOwnerAndAComputer[0], "/api/interact", map[string]any{"name": own, "data": []any{map[string]string{"d": "x"}}, "cesr_signature": sig}},
		} {
			if rec := c.who.ask(t, w, http.MethodPost, c.path, c.body); rec.Code != http.StatusCreated {
				t.Fatalf("%s by %s: %d %s", c.path, c.who.name, rec.Code, rec.Body)
			}
			if err := s.itsKeyLogHolds(own); err != nil {
				t.Fatalf("%s by %s with %s: %v", c.path, c.who.name, kind, err)
			}
		}
		events, _ := s.DataStore.GetEvents(own)
		for _, ev := range events {
			if strings.Contains(strings.Join(append(ev.Signatures, ev.CesrSignature), " "), sig) {
				t.Errorf("event %d is kept with %s", ev.SequenceNumber, kind)
			}
		}
		creds, _ := s.DataStore.GetCredentials()
		for _, c := range creds {
			if c.CesrSignature == sig {
				t.Errorf("a credential is kept with %s", kind)
			}
		}
	}
	said := aGrantFor(t, s, "Eone")
	if g := s.findCapabilityGrant("Eone"); g == nil || g.SAID != said {
		t.Error("a grant given afterwards does not count")
	}
}

// Where the key is on another device no signature sent with a request makes an
// event here either.
func TestWithTheKeyElsewhereASignatureSentMakesNoEvent(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	moveTheKeyElsewhere(t, s)
	before := keyLogLength(s)
	for kind, sig := range signaturesACallerSends(t, w) {
		for _, who := range theOwnerAndAComputer {
			rec := who.ask(t, w, http.MethodPost, "/api/credential/issue", map[string]any{"schema_said": schemas.EmployeeAuthorization.SAID,
				"holder_aid": "Eholder", "claims": claimsOfASchema(t, schemas.EmployeeAuthorization), "cesr_signature": sig})
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "key_not_held_here") {
				t.Errorf("%s by %s: %d %s", kind, who.name, rec.Code, rec.Body)
			}
		}
	}
	if now := keyLogLength(s); now != before {
		t.Errorf("the key log has %d events, had %d", now, before)
	}
}

// The routes that take a key event, or a signature for one, from their caller
// are closed to a computer, so it hands in none.
func TestAComputerHandsInNoKeyEvent(t *testing.T) {
	w := newControllerWorld(t)
	before := keyLogLength(w.s)
	for _, path := range []string{"/api/store/event", "/api/interact", "/api/events/commit", "/api/events/signature", "/api/signing-requests/adopt"} {
		rec := theOwnerAndAComputer[1].ask(t, w, http.MethodPost, path, map[string]any{"aid": w.s.OwnerRootAID(), "event_type": "ixn",
			"sequence_number": before, "event_json": "{}", "name": w.s.OwnerRootAID(), "data": []any{map[string]string{"d": "x"}}})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), reasonOwnerOnly) {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if now := keyLogLength(w.s); now != before {
		t.Errorf("the key log has %d events, had %d", now, before)
	}
}

// everyRefusalToIssue is what the owner reads at each way to issue while the key
// log does not verify to its end.
func everyRefusalToIssue(t *testing.T, w *controllerWorld) map[string]string {
	t.Helper()
	out := map[string]string{}
	if _, err := w.s.issueCapabilityGrant(anAIAgent(w.s, "Enew", "system.info.read"), coretypes.Authority{}); err != nil {
		out["a grant"] = err.Error()
	} else {
		t.Error("a grant was issued")
	}
	guardianship := map[string]any{"schema_said": schemas.Guardianship.SAID, "holder_aid": "Eguardian",
		"claims": map[string]any{"dependent_name": "Sam", "guardian_type": "minor_child"}}
	for path, body := range map[string]any{
		"/api/credential/issue":   guardianship,
		"/api/credential/prepare": guardianship,
		"/api/guardianship/":      map[string]any{"type": "minor_child", "dependent_name": "Pat"},
	} {
		rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, path, body)
		if rec.Code != http.StatusConflict {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
		out[path] = rec.Body.String()
	}
	return out
}

// Events an earlier version wrote without the key are mended by discarding them,
// so that is what whoever asks reads, at every way to issue and in Activity, and
// it helps. Nobody is sent to a backup.
func TestUnsignedEventsAreMendedByDiscardingThem(t *testing.T) {
	const discard = "/api/key-log/unsigned-events/discard"
	w := newControllerWorld(t)
	s := w.s
	s.localOwnerSecret = testOwnerSecret
	one, two := aGrantFor(t, s, "Eone"), aGrantFor(t, s, "Etwo")
	damages(t, s, two, `cesr_signature = '', signatures = ''`)
	e := moveTheKeyElsewhere(t, s)
	said := everyRefusalToIssue(t, w)
	said["pairing a computer"] = e.pairMachine(t, grantFor(5, GradeEnrolled)).Body.String()
	s.settleTheCredentials()
	rows := logNotRead(t, s, two)
	if len(rows) != 1 || !strings.Contains(rows[0].Reason, "then grant it again. Issued") {
		t.Fatalf("the owner reads %+v", rows)
	}
	said["Activity"] = rows[0].Reason
	for where, what := range said {
		if !strings.Contains(what, discard) || strings.Contains(what, "backup") {
			t.Errorf("%s says %s", where, what)
		}
	}
	if g := s.findCapabilityGrant("Eone"); g == nil || g.SAID != one || s.findCapabilityGrant("Etwo") != nil {
		t.Error("the grant before them does not count, or the one among them does")
	}
	if rec := theOwnerAndAComputer[0].ask(t, w, http.MethodPost, discard, nil); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	if err := s.itsKeyLogHolds(s.OwnerRootAID()); err != nil {
		t.Error(err)
	}
	resetSeenSignatures(t)
	if rec := e.pairMachine(t, grantFor(5, GradeEnrolled)); rec.Code >= 300 {
		t.Errorf("pairing afterwards: %d %s", rec.Code, rec.Body)
	}
}

// Where a number is missing, as after a guardianship an earlier version made,
// whoever asks, and Activity, say which one, that no backup is restored for a
// guardianship's, that this version can't put it back, and that a backup is what
// helps where none was made. Activity says it before what is cut from a long row. A
// log damaged before that place is still one that a backup mends.
func TestAMissingNumberSaysWhenABackupHelps(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	before := aGrantFor(t, s, "Ebefore")
	// Made as an earlier version did: the engine holds the event, and the store
	// was never given it.
	if _, err := s.KeriDriver.IssueCredential(s.OwnerRootAID(), map[string]interface{}{"dependent_name": "Sam", "guardian_type": "minor_child"},
		schemas.Guardianship.SAID, s.OwnerRootAID(), nil); err != nil {
		t.Fatal(err)
	}
	after := aGrantFor(t, s, "Eafter")
	said := everyRefusalToIssue(t, w)
	s.settleTheCredentials()
	rows := logNotRead(t, s, after)
	if len(rows) != 1 || !strings.Contains(rows[0].Reason, "Issued") {
		t.Fatalf("the owner reads %+v", rows)
	}
	said["Activity"] = rows[0].Reason
	var lacks keyLogLacksEvent
	if err := s.itsKeyLogHolds(s.OwnerRootAID()); !errors.As(err, &lacks) {
		t.Fatal(err)
	}
	for where, what := range said {
		for _, part := range []string{fmt.Sprintf("lacks event %d", lacks), "with an earlier version, don't restore a backup for this",
			"this version can't do it yet", fmt.Sprintf("If you never made one, set this Identity Agent up again from a backup made before event %d", lacks)} {
			if !strings.Contains(what, part) {
				t.Errorf("%s doesn't say %q: %s", where, part, what)
			}
		}
		if strings.Contains(strings.ToLower(what), "an update") || strings.Contains(what, "made before the damage") {
			t.Errorf("%s says %s", where, what)
		}
	}
	for schema := range schemas.Catalog {
		c := store.CredentialRecord{SchemaSAID: schema, HolderAID: strings.Repeat("E", maxWhyLen)}
		if row := clampWhy(whyItsLogIsWaitedFor(c, shownKeyLogUnread, keyLogLacksEvent(1234567))); !strings.Contains(row, "made before event 1234567. Issued") {
			t.Errorf("cut too early: %s", row)
		}
	}
	if g := s.findCapabilityGrant("Ebefore"); g == nil || g.SAID != before || s.findCapabilityGrant("Eafter") != nil {
		t.Error("the grant before it does not count, or the one after it does")
	}
	damages(t, s, before, `raw_bytes_b64 = ''`)
	if err := s.itsKeyLogHolds(s.OwnerRootAID()); err == nil || !strings.Contains(err.Error(), "from a backup made before the damage") {
		t.Errorf("damaged before that place: %v", err)
	}
}
