package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/keyderivation"
	"identity-agent-core/store"
)

// issuedTo issues a credential to a contact over the route a person's app
// uses, and returns the status and the credential's identifier.
func issuedTo(t *testing.T, s *CoreServer, contact string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local(http.MethodPost, "/api/credential/issue",
		`{"claims":{"role":"engineer"},"schema_said":"EBdXt3gIXOf2BBWNHdSXCJnFJL5OuQPyM5K0neuniccM","holder_aid":"`+contact+`"}`))
	var got struct {
		SAID string `json:"acdc_said"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	return w.Code, got.SAID
}

// theContactLogIs fails unless the log kept for our identifier with c has n
// events and verifies, signatures and all, as the log of that identifier.
func theContactLogIs(t *testing.T, s *CoreServer, c *store.ContactRecord, n int) []store.EventRecord {
	t.Helper()
	events, err := s.DataStore.GetEvents(c.RelationshipAID)
	if err != nil || len(events) != n {
		t.Fatalf("%d events are kept, want %d (%v)", len(events), n, err)
	}
	in, ok := drivers.ValidateKELInputFromRecords(c.RelationshipAID, ownLogForVerification(events))
	if !ok {
		t.Fatal("the kept log has an event without its bytes")
	}
	if got, err := s.KeriDriver.ValidateKELBytes(in); err != nil || !got.KelVerified {
		t.Fatalf("the kept log does not verify: %+v, %v", got, err)
	}
	return events
}

// The key log of our identifier with a contact goes on where it was after a
// restart: the next event follows the ones already kept.
func TestAContactsOwnLogOutlivesARestart(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	founded, err := s.KeriDriver.GetKel(contactLogName(c.AID))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	before := theContactLogIs(t, s, c, 2)
	if raw, err := drivers.DecodeRawBytes(founded.RawEventsB64[0]); err != nil ||
		before[0].RawBytesB64 != base64.StdEncoding.EncodeToString(raw) {
		t.Fatal("the founding made again is not the one the identifier was made with")
	}

	started := restartedOver(t, s)
	if code, _ := issuedTo(t, started, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact after a restart answered %d", code)
	}
	after := theContactLogIs(t, started, c, 3)
	for i := range before {
		if after[i].RawBytesB64 != before[i].RawBytesB64 {
			t.Fatalf("event %d is not the one kept before the restart", i)
		}
	}
}

// A backup of the database carries the log, and a restore brings it back.
func TestAContactsOwnLogIsInABackup(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	st := s.DataStore.(*store.SQLiteStore)
	was, _, err := st.WhatOnlyABackupBringsBack()
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	if is, _, err := st.WhatOnlyABackupBringsBack(); err != nil || string(is) == string(was) {
		t.Fatalf("a new event of the log does not ask for a new backup (%v)", err)
	}
	snap := filepath.Join(t.TempDir(), "snap.db")
	if _, err := st.DB().Exec("VACUUM INTO ?", snap); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DELETE FROM kel WHERE aid = ?`, `DELETE FROM contacts WHERE relationship_aid = ?`} {
		if _, err := st.DB().Exec(q, c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ImportSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	theContactLogIs(t, s, c, 2)
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact after a restore answered %d", code)
	}
	theContactLogIs(t, s, c, 3)
}

// keepsNoInteraction is a store that cannot save an interaction.
type keepsNoInteraction struct{ store.Store }

func (k keepsNoInteraction) SaveContactEvent(contact string, ev store.EventRecord) error {
	if ev.EventType == "ixn" {
		return errors.New("the disk is full")
	}
	return k.Store.SaveContactEvent(contact, ev)
}

// A credential whose anchoring event cannot be kept is not issued, and the
// next one takes its place in the log and not the place after it.
func TestACredentialWhoseEventCannotBeKeptIsNotIssued(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	whole := s.DataStore
	replaceStore(t, s, keepsNoInteraction{whole})
	if code, said := issuedTo(t, s, c.AID); code != http.StatusInternalServerError || said != "" {
		t.Fatalf("answered %d with credential %q", code, said)
	}
	if held, err := whole.GetCredentialsFiltered("", ""); err != nil || len(held) != 0 {
		t.Fatalf("%d credentials are kept, want none (%v)", len(held), err)
	}
	replaceStore(t, s, whole)
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing once the store works answered %d", code)
	}
	theContactLogIs(t, s, c, 2)
}

// A restore over a log this device has extended differently since the backup
// keeps one of the two whole, never some events of each.
func TestARestoreDoesNotJoinTwoLogsOfOneContact(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	st := s.DataStore.(*store.SQLiteStore)
	issue := func() {
		t.Helper()
		if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
			t.Fatalf("issuing to a contact answered %d", code)
		}
	}
	issue()
	issue()
	snap := filepath.Join(t.TempDir(), "snap.db")
	if _, err := st.DB().Exec("VACUUM INTO ?", snap); err != nil {
		t.Fatal(err)
	}
	// Back at the state of an older backup, and gone on from there.
	if _, err := st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 2`, c.RelationshipAID); err != nil {
		t.Fatal(err)
	}
	issue()
	issue()
	held := theContactLogIs(t, s, c, 4)
	if err := st.ImportSnapshot(snap); err != nil {
		t.Fatal(err)
	}
	for i, ev := range theContactLogIs(t, s, c, 4) {
		if ev.RawBytesB64 != held[i].RawBytesB64 {
			t.Fatalf("event %d is the backup's among the ones held here", i)
		}
	}
	issue()
	theContactLogIs(t, s, c, 5)
}

// overtaken is a store in which another writer, as a restore is, fills the
// place an event is about to take.
type overtaken struct {
	store.Store
	first store.EventRecord
}

func (o overtaken) SaveContactEvent(contact string, ev store.EventRecord) error {
	if ev.EventType == "ixn" {
		if err := o.Store.SaveEvent(o.first); err != nil {
			return err
		}
	}
	return o.Store.SaveContactEvent(contact, ev)
}

// An event already kept is never replaced by another at its place.
func TestAnEventKeptMeanwhileIsNotReplaced(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	kept := theContactLogIs(t, s, c, 2)[1]
	st := s.DataStore.(*store.SQLiteStore)
	if _, err := st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 1`, c.RelationshipAID); err != nil {
		t.Fatal(err)
	}
	replaceStore(t, s, overtaken{st, kept})
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusInternalServerError {
		t.Fatalf("answered %d where the place was taken", code)
	}
	if now := theContactLogIs(t, s, c, 2)[1]; now.RawBytesB64 != kept.RawBytesB64 {
		t.Fatal("the event kept meanwhile was replaced")
	}
}

// A log whose last event cannot be read is not taken for a shorter one.
func TestAContactLogWithAnUnreadableEventIsNotExtended(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	st := s.DataStore.(*store.SQLiteStore)
	if _, err := st.DB().Exec(`UPDATE kel SET event_json = 'x' WHERE aid = ? AND seq_num = 1`, c.RelationshipAID); err != nil {
		t.Fatal(err)
	}
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusInternalServerError {
		t.Fatalf("answered %d, want the log refused", code)
	}
	if err := s.loadContactLog(*c); err == nil {
		t.Fatal("the log was loaded without its last event")
	}
}

// Credentials issued to one contact at once each get a place of their own.
func TestCredentialsIssuedToAContactAtOnceEachHaveAPlace(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
				t.Errorf("issuing to a contact answered %d", code)
			}
		})
	}
	wg.Wait()
	theContactLogIs(t, s, c, 9)
}

// A contact's row whose bytes do not make the identifier it names founds no
// other in its place.
func TestAContactRowThatMakesAnotherIdentifierIsRefused(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	st := s.DataStore.(*store.SQLiteStore)
	if _, err := st.DB().Exec(`UPDATE contacts SET key_bytes = randomblob(32) WHERE aid = ?`, c.AID); err != nil {
		t.Fatal(err)
	}
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusInternalServerError {
		t.Fatalf("answered %d", code)
	}
	if events, _ := s.DataStore.GetEvents(c.RelationshipAID); len(events) != 0 {
		t.Fatalf("%d events are kept for it", len(events))
	}
}

func deletedOverTheRoute(s *CoreServer, contact string) int {
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local(http.MethodDelete, "/api/contacts/"+contact, ""))
	return w.Code
}

// goneMeanwhile is a store in which the contact is deleted just before an
// event of the given type is saved.
type goneMeanwhile struct {
	store.Store
	core *CoreServer
	at   string
}

func (g goneMeanwhile) SaveContactEvent(contact string, ev store.EventRecord) error {
	if ev.EventType == g.at {
		if code := deletedOverTheRoute(g.core, contact); code != http.StatusNoContent {
			return errors.New("the contact could not be deleted")
		}
	}
	return g.Store.SaveContactEvent(contact, ev)
}

// A contact deleted while a credential is issued to it leaves no log behind,
// and the credential is not issued.
func TestAContactDeletedMeanwhileLeavesNoLog(t *testing.T) {
	for _, at := range []string{"icp", "ixn"} {
		s := adoptingOwner(t)
		c := meetsAContact(t, s)
		whole := s.DataStore
		replaceStore(t, s, goneMeanwhile{whole, s, at})
		if code, said := issuedTo(t, s, c.AID); code != http.StatusInternalServerError || said != "" {
			t.Fatalf("%s: answered %d with credential %q", at, code, said)
		}
		if held, err := whole.GetContact(c.AID); err != nil || held != nil {
			t.Fatalf("%s: the contact was not deleted (%v)", at, err)
		}
		if left, err := whole.GetEvents(c.RelationshipAID); err != nil || len(left) != 0 {
			t.Fatalf("%s: %d events are left (%v)", at, len(left), err)
		}
	}
}

// Where the root seed cannot be read, a contact with a log is not deleted: the
// log could not be told from another, and would be left without its contact.
func TestAContactIsNotDeletedWhereItsLogCannotBeProved(t *testing.T) {
	s := adoptingOwner(t)
	with, without := meetsAContact(t, s), meetsAContact(t, s)
	if code, _ := issuedTo(t, s, with.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	s.DataDir = t.TempDir()
	if code := deletedOverTheRoute(s, with.AID); code != http.StatusInternalServerError {
		t.Fatalf("deleting a contact with a log answered %d", code)
	}
	if held, err := s.DataStore.GetContact(with.AID); err != nil || held == nil {
		t.Fatalf("the contact is gone (%v)", err)
	}
	theContactLogIs(t, s, with, 2)
	if code := deletedOverTheRoute(s, without.AID); code != http.StatusNoContent {
		t.Fatalf("deleting a contact with no log answered %d", code)
	}
}

// Deleting a contact deletes the log of our identifier with it, and no log
// that is not a contact's.
func TestDeletingAContactDeletesOurLogWithIt(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	own, err := s.DataStore.GetIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.SaveEvent(store.EventRecord{AID: own.AID, SequenceNumber: 1, EventType: "ixn", EventJSON: `{"t":"ixn"}`}); err != nil {
		t.Fatal(err)
	}
	st := s.DataStore.(*store.SQLiteStore)
	misled := "ECONTACTNAMINGOURIDENTITY"
	if _, err := st.DB().Exec(`INSERT INTO contacts (aid, alias, public_key, oobi_url, verified, discovered_at, status, relationship_aid, key_scheme, key_bytes)
		VALUES (?, '', '', '', 0, '', '', ?, 1, x'00')`, misled, own.AID); err != nil {
		t.Fatal(err)
	}
	if s.isOursWithAContact(own.AID) {
		t.Fatal("a contact's row hides this identity's own log")
	}
	for _, aid := range []string{c.AID, misled} {
		if code := deletedOverTheRoute(s, aid); code != http.StatusNoContent {
			t.Fatalf("deleting a contact answered %d", code)
		}
		if held, err := s.DataStore.GetContact(aid); err != nil || held != nil {
			t.Fatalf("the contact is still kept (%v)", err)
		}
	}
	if left, _ := s.DataStore.GetEvents(c.RelationshipAID); len(left) != 0 {
		t.Fatalf("%d events of our identifier with a deleted contact are left", len(left))
	}
	if left, _ := s.DataStore.GetEvents(own.AID); len(left) == 0 {
		t.Fatal("the identity's own log was deleted with a contact")
	}
}

// A kept log that does not hold together is not extended: an event signed
// from part of it would be a second one where the contact may have been shown another.
func TestAContactLogThatDoesNotVerifyIsNotExtended(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	for range 2 {
		if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
			t.Fatalf("issuing to a contact answered %d", code)
		}
	}
	st := s.DataStore.(*store.SQLiteStore)
	if _, err := st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 1`, c.RelationshipAID); err != nil {
		t.Fatal(err)
	}
	for _, core := range []*CoreServer{s, restartedOver(t, s)} {
		if code, _ := issuedTo(t, core, c.AID); code != http.StatusInternalServerError {
			t.Fatalf("a log with an event missing was extended: %d", code)
		}
	}
	if events, _ := s.DataStore.GetEvents(c.RelationshipAID); len(events) != 2 {
		t.Fatalf("%d events are kept, want the 2 that were", len(events))
	}
}

// Keeping the log does not publish it: whoever asks this Identity Agent's
// public address for the identifier is told what a stranger's would get.
func TestOurIdentifierWithAContactIsNotServedToAnybody(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	const nobody = "EFounding0000000000000000000000000000000000A"
	started := restartedOver(t, s)
	if code, _ := issuedTo(t, started, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact after a restart answered %d", code)
	}
	events, _ := started.DataStore.GetEvents(c.RelationshipAID)
	var last struct {
		SAID string `json:"d"`
	}
	if err := json.Unmarshal([]byte(events[len(events)-1].EventJSON), &last); err != nil {
		t.Fatal(err)
	}
	// The third is the second once the contact is deleted there.
	for i, core := range []*CoreServer{s, started, started} {
		if i == 2 {
			if code := deletedOverTheRoute(core, c.AID); code != http.StatusNoContent {
				t.Fatalf("deleting the contact answered %d", code)
			}
		}
		router := core.buildRouter()
		for _, path := range []string{"/public/oobi/%", "/%/did.json", "/%/kel", "/public/%/did.json"} {
			ask := func(aid string) int {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, remote(http.MethodGet, strings.Replace(path, "%", aid, 1), ""))
				return w.Code
			}
			ours, unknown := ask(c.RelationshipAID), ask(nobody)
			if ours == http.StatusOK || ours != unknown {
				t.Errorf("GET %s answered %d for our identifier and %d for an unknown one", path, ours, unknown)
			}
		}
		said := func(path string) string {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, remote(http.MethodGet, path, ""))
			return w.Body.String()
		}
		for _, event := range []string{c.RelationshipAID, last.SAID} {
			ours, unknown := said("/api/kerl?event_said="+event), said("/api/kerl?event_said="+nobody)
			if strings.ReplaceAll(ours, event, nobody) != unknown {
				t.Errorf("an event of our log is told apart from an unknown one:\n%s\n%s", ours, unknown)
			}
		}
		// The engine's own name for it, made from the contact's identifier.
		for _, path := range []string{"/%/did.json", "/%/kel"} {
			if got := said(strings.Replace(path, "%", contactLogName(c.AID), 1)); strings.Contains(got, c.RelationshipAID) {
				t.Errorf("GET %s names our identifier: %s", path, got)
			}
		}
		if core.issuerLogForVerification(c.RelationshipAID) != nil {
			t.Error("checking a credential of ours looks our identifier with a contact up")
		}
	}
}

// A restore brings back the log of an identifier of ours only with the contact
// it is for, and never a shorter or a damaged one as if it were whole.
func TestARestoreBringsBackAContactLogWithItsContact(t *testing.T) {
	type held struct {
		s  *CoreServer
		c  *store.ContactRecord
		st *store.SQLiteStore
	}
	begun := func(t *testing.T, issued int) held {
		s := adoptingOwner(t)
		h := held{s, meetsAContact(t, s), s.DataStore.(*store.SQLiteStore)}
		for range issued {
			if code, _ := issuedTo(t, s, h.c.AID); code != http.StatusCreated {
				t.Fatalf("issuing to a contact answered %d", code)
			}
		}
		return h
	}
	backup := func(t *testing.T, h held) string {
		snap := filepath.Join(t.TempDir(), "snap.db")
		if _, err := h.st.DB().Exec("VACUUM INTO ?", snap); err != nil {
			t.Fatal(err)
		}
		return snap
	}
	restore := func(t *testing.T, h held, snap string) {
		if err := h.st.ImportSnapshot(snap); err != nil {
			t.Fatal(err)
		}
	}
	forget := func(t *testing.T, h held) {
		if code := deletedOverTheRoute(h.s, h.c.AID); code != http.StatusNoContent {
			t.Fatalf("deleting the contact answered %d", code)
		}
	}
	t.Run("the contact was deleted here", func(t *testing.T) {
		h := begun(t, 2)
		snap := backup(t, h)
		forget(t, h)
		restore(t, h, snap)
		theContactLogIs(t, h.s, h.c, 3)
	})
	t.Run("and the backup's log is damaged", func(t *testing.T) {
		h := begun(t, 3)
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 1`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		snap := backup(t, h)
		forget(t, h)
		restore(t, h, snap)
		if events, err := h.st.GetEvents(h.c.RelationshipAID); err != nil || len(events) != 3 {
			t.Fatalf("%d events are kept, want the backup's 3 (%v)", len(events), err)
		}
		if code, _ := issuedTo(t, h.s, h.c.AID); code != http.StatusInternalServerError {
			t.Fatalf("a damaged log was begun again: %d", code)
		}
	})
	t.Run("the log here is damaged and the backup's is shorter", func(t *testing.T) {
		h := begun(t, 1)
		snap := backup(t, h)
		for range 3 {
			if code, _ := issuedTo(t, h.s, h.c.AID); code != http.StatusCreated {
				t.Fatalf("issuing to a contact answered %d", code)
			}
		}
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 2`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		restore(t, h, snap)
		if events, err := h.st.GetEvents(h.c.RelationshipAID); err != nil || len(events) != 4 {
			t.Fatalf("%d events are kept, want the 4 held here (%v)", len(events), err)
		}
		if code, _ := issuedTo(t, h.s, h.c.AID); code != http.StatusInternalServerError {
			t.Fatalf("an event was signed at a place already used: %d", code)
		}
	})
	t.Run("the log here is damaged and the backup's is as long", func(t *testing.T) {
		h := begun(t, 3)
		snap := backup(t, h)
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 2`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		restore(t, h, snap)
		theContactLogIs(t, h.s, h.c, 4)
	})
	t.Run("the backup's log is damaged and goes on past the one here", func(t *testing.T) {
		h := begun(t, 3)
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 1`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		snap := backup(t, h)
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num > 0`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		if code, _ := issuedTo(t, h.s, h.c.AID); code != http.StatusCreated {
			t.Fatalf("issuing to a contact answered %d", code)
		}
		restore(t, h, snap)
		if events, err := h.st.GetEvents(h.c.RelationshipAID); err != nil || len(events) != 4 {
			t.Fatalf("%d events are kept, want the 2 held here and the backup's 2 later ones (%v)", len(events), err)
		}
		if code, _ := issuedTo(t, h.s, h.c.AID); code != http.StatusInternalServerError {
			t.Fatalf("an event was signed at a place the backup shows used: %d", code)
		}
	})
	t.Run("and the one here has the event it lacks", func(t *testing.T) {
		h := begun(t, 3)
		whole := backup(t, h)
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num = 1`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		snap := backup(t, h)
		restore(t, h, whole)
		if _, err := h.st.DB().Exec(`DELETE FROM kel WHERE aid = ? AND seq_num > 1`, h.c.RelationshipAID); err != nil {
			t.Fatal(err)
		}
		theContactLogIs(t, h.s, h.c, 2)
		restore(t, h, snap)
		theContactLogIs(t, h.s, h.c, 4)
	})
	t.Run("the contact was added again", func(t *testing.T) {
		h := begun(t, 2)
		snap := backup(t, h)
		forget(t, h)
		again := *h.c
		again.RelationshipAID, again.KeyScheme, again.KeyBytes = "", 0, nil
		if _, _, err := h.s.keepContactWithItsIdentifier(again); err != nil {
			t.Fatal(err)
		}
		restore(t, h, snap)
		if events, err := h.st.GetEvents(h.c.RelationshipAID); err != nil || len(events) != 0 {
			t.Fatalf("%d events of an identifier no contact has are back (%v)", len(events), err)
		}
	})
}

// A contact's row that names an owner identity held here does not hide it: its
// log is published, whatever the row says.
func TestAContactRowDoesNotHideAnOwnerIdentity(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	if !s.isOursWithAContact(c.RelationshipAID) {
		t.Fatal("our identifier with a contact is not known as one")
	}
	drawn := []byte(strings.Repeat("o", 32))
	if err := s.DataStore.RecordDraw(int(keyderivation.MachineOwner), drawn); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.RememberDrawnMachineOwnerIdentity(c.RelationshipAID, drawn, "individual"); err != nil {
		t.Fatal(err)
	}
	if s.isOursWithAContact(c.RelationshipAID) {
		t.Fatal("an owner identity is hidden by a contact's row that names it")
	}
}

// A credential is handed out once its event is kept, so the event is on disk
// by then, and does not go with the power.
func TestAContactsEventIsOnDiskWhenItIsKept(t *testing.T) {
	s := adoptingOwner(t)
	c := meetsAContact(t, s)
	db := s.DataStore.(*store.SQLiteStore).DB()
	for _, q := range []string{`CREATE TABLE seen (synchronous INTEGER)`,
		`CREATE TRIGGER see AFTER INSERT ON kel BEGIN INSERT INTO seen SELECT synchronous FROM pragma_synchronous; END`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := issuedTo(t, s, c.AID); code != http.StatusCreated {
		t.Fatalf("issuing to a contact answered %d", code)
	}
	var events, least int
	if err := db.QueryRow(`SELECT COUNT(*), MIN(synchronous) FROM seen`).Scan(&events, &least); err != nil {
		t.Fatal(err)
	}
	if events != 2 || least != 2 {
		t.Fatalf("%d events were written, with synchronous at least %d, want 2 at 2 (FULL)", events, least)
	}
}
