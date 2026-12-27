package recovery

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/store"
)

func aCredentialOnRecord(t *testing.T, issuer, says, status string) store.CredentialRecord {
	t.Helper()
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: "Eschema", Issuer: issuer, Recipient: "Eholder",
		Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","says":"` + says + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return store.CredentialRecord{SAID: cred.SAID, IssuerAID: issuer, HolderAID: "Eholder", SchemaSAID: "Eschema",
		AcdcJson: base64.StdEncoding.EncodeToString(raw), IssuedAt: "2026-01-01T00:00:00Z", Status: status, Format: "acdc",
		IxnSAID: "Eixn", RegistrySAID: "Eregistry", IssSAID: "Eiss"}
}

func theRecordOf(t *testing.T, st store.Store, said string) *store.CredentialRecord {
	t.Helper()
	rec, err := st.GetCredential(said)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// A restore in place, from an archive this program made: what is held stays as it
// is, and what is missing comes back.
func TestARestoreInPlaceKeepsWhatIsHeld(t *testing.T) {
	dir, st := machineWithAnIdentity(t)
	defer st.Close()
	keep := func(rec store.CredentialRecord) store.CredentialRecord {
		t.Helper()
		if err := st.SaveCredential(rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	var withdrawn []store.CredentialRecord
	for _, status := range []string{"revoked", "withdrawing", "superseded", "discarded"} {
		rec := keep(aCredentialOnRecord(t, "Eown", "later "+status, "issued"))
		rec.Status = status
		withdrawn = append(withdrawn, rec)
	}
	missing := aCredentialOnRecord(t, "Etheirs", "missing here", "received")
	missing.IxnSAID, missing.RegistrySAID, missing.IssSAID = "", "", ""
	keep(missing)
	genuineRecord := func(rec store.CredentialRecord) store.CredentialRecord {
		rec.IxnSAID, rec.RegistrySAID, rec.IssSAID = "", "", ""
		return rec
	}
	// The archive holds a document where this device will hold the credential.
	genuine := genuineRecord(aCredentialOnRecord(t, "Etheirs", "the genuine one", "received"))
	document := genuine
	document.AcdcJson = `{"@context":[],"d":"` + genuine.SAID + `"}`
	keep(document)

	archive := archiveOf(t, dir, st)
	for _, rec := range withdrawn {
		if err := st.UpdateCredentialStatus(rec.SAID, rec.Status); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteCredential(missing.SAID); err != nil {
		t.Fatal(err)
	}
	keep(genuine)

	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: testPhrase})
	if err != nil {
		t.Fatal(err)
	}
	if err := aServiceOnAPersonsDevice(dir, st, nil).applyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(payload.notes, "\n"); strings.Count(notes, genuine.SAID) != 1 || !strings.Contains(notes, "holds another record") {
		t.Errorf("the person is told: %s", notes)
	}
	for _, want := range append(withdrawn, missing, genuine) {
		if got := theRecordOf(t, st, want.SAID); got == nil || *got != want {
			t.Errorf("want %+v\ngot  %+v", want, got)
		}
	}
}

// Onto a new device an archive brings its credentials with their standing. An
// accepted one that cannot be checked is kept as unchecked, a waiting one is left
// out, and the person is told of each by its identifier.
func TestARestoreDropsNoCredentialSilently(t *testing.T) {
	oldDir, oldStore := machineWithAnIdentity(t)
	revoked := aCredentialOnRecord(t, "Eown", "withdrawn before", "revoked")
	issued := aCredentialOnRecord(t, "Eown", "in force", "issued")
	for _, rec := range []store.CredentialRecord{revoked, issued} {
		if err := oldStore.SaveCredential(rec); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(oldDir, "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	onRecord := func(said, contents, status string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO credentials (said, issuer_aid, acdc_json, status, format) VALUES (?, 'Etheirs', ?, ?, 'acdc')`,
			said, contents, status); err != nil {
			t.Fatal(err)
		}
	}
	laidOut := aCredentialOnRecord(t, "Etheirs", "laid out", "received")
	raw, _ := base64.StdEncoding.DecodeString(laidOut.AcdcJson)
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	onRecord(laidOut.SAID, pretty.String()+"\n", "received")
	context := `{"@context":["https://www.w3.org/ns/credentials/v2"]`
	want := map[string]string{laidOut.SAID: "received", "Ecompact": "unchecked", "urn:uuid:1": "unchecked", "urn:uuid:2": "received"}
	onRecord("Ecompact", `{"v":"ACDC10JSON000100_","d":"Ecompact","i":"Etheirs","s":"Es","a":"Esubject"}`, "received")
	onRecord("urn:uuid:1", context+`,"id":"urn:uuid:1"}`, "received")
	onRecord("urn:uuid:2", context+`,"d":"urn:uuid:2"}`, "received")
	onRecord("urn:uuid:3", context+`,"d":"urn:uuid:3"}`, "pending_inbound")

	archive := archiveOf(t, oldDir, oldStore)
	oldStore.Close()
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: testPhrase})
	if err != nil {
		t.Fatal(err)
	}
	newDir := t.TempDir()
	newStore, err := store.NewSQLiteStore(newDir)
	if err != nil {
		t.Fatal(err)
	}
	defer newStore.Close()
	if err := aServiceOnAPersonsDevice(newDir, newStore, nil).applyPayload(payload); err != nil {
		t.Fatalf("the restore stopped: %v", err)
	}
	for said, status := range want {
		if got := theRecordOf(t, newStore, said); got == nil || got.Status != status {
			t.Errorf("%s: want %s, got %+v", said, status, got)
		}
	}
	if got := theRecordOf(t, newStore, "urn:uuid:3"); got != nil {
		t.Errorf("one waiting that cannot be checked came back: %+v", got)
	}
	for _, want := range []store.CredentialRecord{revoked, issued} {
		if got := theRecordOf(t, newStore, want.SAID); got == nil || *got != want {
			t.Errorf("want %+v\ngot  %+v", want, got)
		}
	}
	var told []string
	for _, note := range payload.notes {
		if strings.Contains(note, "credential(s)") {
			told = append(told, note)
		}
	}
	all := strings.Join(told, "\n")
	if len(told) != 2 || !strings.HasPrefix(told[0], "2 credential(s) you had accepted") || !strings.HasPrefix(told[1], "1 credential(s) waiting") ||
		!strings.Contains(told[0], "Ecompact") || !strings.Contains(told[0], "urn:uuid:1") || !strings.Contains(told[1], "urn:uuid:3") ||
		strings.Contains(all, laidOut.SAID) || strings.Contains(all, "urn:uuid:2") {
		t.Errorf("the person is told:\n%s", all)
	}
}

// A credential a restore did not bring back, because the key log here cannot say
// whether it was withdrawn, is named to the person, with what to do.
func TestARestoreNamesWhatTheKeyLogCouldNotJudge(t *testing.T) {
	var report store.RestoredCredentials
	if err := report.Note(store.CredentialRecord{SAID: "Enotjudged"}, false, store.ErrIssuersLogNotRead); err != nil {
		t.Fatalf("it stops the restore: %v", err)
	}
	notes := notesOnCredentials(report)
	if len(notes) != 1 || !strings.Contains(notes[0], "Enotjudged") || !strings.Contains(notes[0], "whether they were withdrawn is not known") ||
		!strings.Contains(notes[0], "Issue them again") {
		t.Errorf("the person is told: %q", notes)
	}
}
