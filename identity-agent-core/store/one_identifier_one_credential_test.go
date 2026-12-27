package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof/foundingprooftest"
)

func aCredentialRecord(t *testing.T, issuer, says, status string) CredentialRecord {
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
	return CredentialRecord{SAID: cred.SAID, IssuerAID: issuer, HolderAID: "Eholder", SchemaSAID: "Eschema",
		AcdcJson: base64.StdEncoding.EncodeToString(raw), IssuedAt: "2026-01-01T00:00:00Z", Status: status, Format: "acdc"}
}

// credentialKeeper is what both stores do with credentials.
type credentialKeeper interface {
	SaveCredential(CredentialRecord) error
	ReceiveCredential(CredentialRecord) (bool, error)
	RestoreCredential(CredentialRecord) (bool, error)
	UpdateCredentialStatus(said, status string) error
	AcceptCredential(string) error
	RejectCredential(string) error
	DeleteCredential(string) error
	GetCredential(string) (*CredentialRecord, error)
	GetCredentials() ([]CredentialRecord, error)
}

func inBothStores(t *testing.T, check func(t *testing.T, s credentialKeeper)) {
	t.Run("sqlite", func(t *testing.T) {
		s, err := NewSQLiteStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		check(t, s)
	})
	t.Run("files", func(t *testing.T) {
		s, err := NewFileStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		check(t, s)
	})
}

func kept(t *testing.T, s credentialKeeper, said string) CredentialRecord {
	t.Helper()
	rec, err := s.GetCredential(said)
	if err != nil || rec == nil {
		t.Fatalf("%s is not held: %v", said, err)
	}
	return *rec
}

// asItStood puts a record there as given: a state a test starts from, which no
// method of the store makes.
func asItStood(t *testing.T, s credentialKeeper, rec CredentialRecord) {
	t.Helper()
	var err error
	switch s := s.(type) {
	case *SQLiteStore:
		_, err = s.db.Exec(`INSERT OR REPLACE INTO credentials (said, issuer_aid, holder_aid, schema_said, acdc_json, ixn_said,
			issued_at, status, format, registry_said, iss_said) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, rec.SAID, rec.IssuerAID,
			rec.HolderAID, rec.SchemaSAID, rec.AcdcJson, rec.IxnSAID, rec.IssuedAt, rec.Status, rec.Format, rec.RegistrySAID, rec.IssSAID)
	case *FileStore:
		err = s.changeCredentials(func(creds map[string]CredentialRecord) error { creds[rec.SAID] = rec; return nil })
	}
	if err != nil {
		t.Fatal(err)
	}
}

// issuerKeptHere makes issuer an identifier used here with a contact, with a key
// log that anchors the credentials given.
func issuerKeptHere(t *testing.T, s credentialKeeper, issuer string, anchored ...string) {
	t.Helper()
	contact := ContactRecord{AID: "Econtact of " + issuer, RelationshipAID: issuer}
	var err error
	switch s := s.(type) {
	case *SQLiteStore:
		_, err = s.db.Exec(`INSERT INTO contacts (aid, relationship_aid, key_scheme) VALUES (?, ?, 1)`, contact.AID, issuer)
	case *FileStore:
		err = s.SaveContact(contact)
	}
	if err != nil {
		t.Fatal(err)
	}
	for i, said := range anchored {
		event := `{"t":"ixn","i":"` + issuer + `","a":[{"i":"` + said + `","s":"0","d":"Eiss"}]}`
		var err error
		switch s := s.(type) {
		case *SQLiteStore:
			_, err = s.db.Exec(`INSERT INTO kel (aid, seq_num, event_type, event_json, public_key, next_key_digest, timestamp) VALUES (?, ?, 'ixn', ?, '', '', '')`, issuer, i+1, event)
		case *FileStore:
			err = s.writeJSON(filepath.Join(s.dir, "kel.json"), []EventRecord{{AID: issuer, SequenceNumber: i + 1, EventType: "ixn", EventJSON: event}})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// itsLogSeals adds an event to issuer's key log that anchors one seal.
func itsLogSeals(t *testing.T, s credentialKeeper, issuer, seal string) {
	t.Helper()
	event := `{"t":"ixn","i":"` + issuer + `","a":[` + seal + `]}`
	var err error
	switch s := s.(type) {
	case *SQLiteStore:
		_, err = s.db.Exec(`INSERT INTO kel (aid, seq_num, event_type, event_json, public_key, next_key_digest, timestamp)
			SELECT ?1, 1 + COALESCE(MAX(seq_num), 0), 'ixn', ?2, '', '', '' FROM kel WHERE aid = ?1`, issuer, event)
	case *FileStore:
		events, lerr := s.loadEvents()
		if lerr != nil {
			t.Fatal(lerr)
		}
		err = s.writeJSON(filepath.Join(s.dir, "kel.json"), append(events, EventRecord{AID: issuer, SequenceNumber: 1 + len(events), EventType: "ixn", EventJSON: event}))
	}
	if err != nil {
		t.Fatal(err)
	}
}

func save(t *testing.T, s credentialKeeper, rec CredentialRecord) {
	t.Helper()
	if err := s.SaveCredential(rec); err != nil {
		t.Fatal(err)
	}
}

func TestAHeldCredentialStands(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		own := aCredentialRecord(t, "Eown", "issued here", "revoked")
		own.RegistrySAID, own.IssSAID, own.IxnSAID = "Eregistry", "Eiss", "Eixn"
		save(t, s, own)
		for _, status := range []string{"pending_inbound", "received"} {
			same := aCredentialRecord(t, "Eown", "issued here", status)
			if written, err := s.ReceiveCredential(same); err != nil || written {
				t.Errorf("%s: written %v, %v", status, written, err)
			}
			if err := s.SaveCredential(same); err != nil {
				t.Errorf("%s, saved: %v", status, err)
			}
		}
		theirs := aCredentialRecord(t, "Etheirs", "theirs", "issued")
		theirs.SAID = own.SAID
		if err := s.SaveCredential(theirs); !errors.Is(err, ErrAnotherCredentialHeld) {
			t.Errorf("another's under its identifier: %v", err)
		}
		otherIssuer := own
		otherIssuer.IssuerAID = "Etheirs"
		if err := s.SaveCredential(otherIssuer); !errors.Is(err, ErrAnotherCredentialHeld) {
			t.Errorf("the same contents by another issuer: %v", err)
		}
		if now := kept(t, s, own.SAID); now != own {
			t.Fatalf("the record became %+v", now)
		}
	})
}

// What is given is checked by itself first.
func TestAReceivedCredentialIsCheckedByItself(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		held := aCredentialRecord(t, "Esomebody", "held", "received")
		if _, err := s.ReceiveCredential(held); err != nil {
			t.Fatal(err)
		}
		for _, status := range []string{"pending_inbound", "received"} {
			for _, said := range []string{held.SAID, "Enothing"} {
				wrong := aCredentialRecord(t, "Etheirs", "theirs", status)
				wrong.SAID = said
				if _, err := s.ReceiveCredential(wrong); !errors.Is(err, ErrNotItsIdentifier) {
					t.Errorf("%s under %s: %v", status, said, err)
				}
				if err := s.SaveCredential(wrong); !errors.Is(err, ErrNotItsIdentifier) {
					t.Errorf("%s under %s, saved: %v", status, said, err)
				}
			}
			wrong := aCredentialRecord(t, "Etheirs", "theirs", status)
			wrong.IssuerAID = "Esender"
			if _, err := s.ReceiveCredential(wrong); !errors.Is(err, ErrNotItsIdentifier) {
				t.Errorf("%s from another issuer: %v", status, err)
			}
		}
		document := CredentialRecord{SAID: "Eanother", AcdcJson: `{"@context":[],"d":"Edocument"}`, Status: "received"}
		if _, err := s.ReceiveCredential(document); !errors.Is(err, ErrNotItsIdentifier) {
			t.Errorf("a document under another identifier: %v", err)
		}
		for _, status := range []string{"issued", CredentialUnchecked, "revoked"} {
			if _, err := s.ReceiveCredential(aCredentialRecord(t, "Etheirs", "theirs", status)); err == nil {
				t.Errorf("a credential was received as %s", status)
			}
		}
		if all, _ := s.GetCredentials(); len(all) != 1 || all[0] != held {
			t.Fatalf("kept: %+v", all)
		}
	})
}

// The issuer's own writes go on: issued over what came in first, marked as it
// is withdrawn, revoked last, with its registry and issuance kept throughout.
func TestTheIssuersOwnRecordMovesOn(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		handedIn := aCredentialRecord(t, "Eown", "issued here", "received")
		if _, err := s.ReceiveCredential(handedIn); err != nil {
			t.Fatal(err)
		}
		issued := handedIn
		issued.Status, issued.RegistrySAID, issued.IssSAID, issued.IxnSAID = "issued", "Eregistry", "Eiss", "Eixn"
		want := issued
		for _, step := range []struct{ saved, stands string }{
			{"issued", "issued"}, {"withdrawing", "withdrawing"}, {"issued", "withdrawing"}, {"superseded", "withdrawing"},
			{"revoked", "revoked"}, {"withdrawing", "revoked"}, {"superseded", "revoked"}, {"discarded", "revoked"}, {"issued", "revoked"},
		} {
			rec := issued
			if rec.Status = step.saved; step.saved != "issued" {
				rec.RegistrySAID, rec.IssSAID = "", ""
			}
			save(t, s, rec)
			want.Status = step.stands
			if now := kept(t, s, issued.SAID); now != want {
				t.Fatalf("%s saved: it is %+v", step.saved, now)
			}
		}
	})
}

func TestAStatusMovesOnlyOn(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		rec := aCredentialRecord(t, "Eown", "issued here", "issued")
		rec.IxnSAID = "Eixn"
		save(t, s, rec)
		for _, step := range []struct {
			asked, stands string
			refused       bool
		}{
			{"superseded", "superseded", false}, {"withdrawing", "withdrawing", false}, {"issued", "withdrawing", true},
			{"received", "withdrawing", true}, {"revoked", "revoked", false}, {"withdrawing", "revoked", false},
			{"discarded", "revoked", false}, {"issued", "revoked", true},
		} {
			if err := s.UpdateCredentialStatus(rec.SAID, step.asked); errors.Is(err, ErrCredentialRecordStays) != step.refused {
				t.Fatalf("%s: %v", step.asked, err)
			}
			if now := kept(t, s, rec.SAID).Status; now != step.stands {
				t.Fatalf("%s asked for: it is %s", step.asked, now)
			}
		}
	})
}

// A record whose contents are not the ones its identifier names gives way to
// the credential whose are, and never the other way round.
func TestARecordGivesWayOnlyToTheCredentialItsIdentifierNames(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		for name, c := range map[string]struct {
			heldAs, heldBy, givenAs, stands string
			refused                         bool
		}{
			"received":                    {"received", "Esomebody", "pending_inbound", "pending_inbound", false},
			"received under its issuer":   {"received", "Eissuer", "pending_inbound", "pending_inbound", false},
			"another's, in force":         {"issued", "Esomebody", "pending_inbound", "pending_inbound", false},
			"another's, withdrawn":        {"revoked", "Esomebody", "pending_inbound", "revoked", true},
			"the issuer's own, in force":  {"issued", "Eissuer", "received", "issued", false},
			"the issuer's own, withdrawn": {"revoked", "Eissuer", "issued", "revoked", false},
		} {
			genuine := aCredentialRecord(t, "Eissuer", name, c.givenAs)
			wrong := genuine
			wrong.IssuerAID, wrong.Status, wrong.AcdcJson = c.heldBy, "issued", `{"@context":[],"d":"`+genuine.SAID+`"}`
			wrong.RegistrySAID, wrong.IssSAID = "Eregistry", "Eiss"
			if c.heldAs == "received" {
				wrong.Status = c.heldAs
			}
			asItStood(t, s, wrong)
			unnamed := wrong
			unnamed.AcdcJson = `{"@context":["other"],"d":"` + genuine.SAID + `"}`
			if err := s.SaveCredential(unnamed); !errors.Is(err, ErrAnotherCredentialHeld) {
				t.Errorf("%s: it gave way to another its identifier does not name: %v", name, err)
			}
			wrong.Status = c.heldAs
			asItStood(t, s, wrong)
			if err := s.SaveCredential(genuine); errors.Is(err, ErrAnotherCredentialHeld) != c.refused {
				t.Errorf("%s: %v", name, err)
			}
			now := kept(t, s, genuine.SAID)
			if now.Status != c.stands || (now.AcdcJson == genuine.AcdcJson) == c.refused {
				t.Errorf("%s: it is %+v", name, now)
			}
			if own := c.heldBy == "Eissuer" && c.heldAs != "received"; own && now.RegistrySAID != "Eregistry" {
				t.Errorf("%s: its registry was lost", name)
			}
			if err := s.SaveCredential(wrong); err == nil && !c.refused && c.heldAs != "" {
				t.Errorf("%s: the genuine one gave way", name)
			}
			if again := kept(t, s, genuine.SAID); again != now {
				t.Errorf("%s: it became %+v", name, again)
			}
		}
	})
}

// A record is accepted, rejected and removed only as its status and its issuer
// allow, decided on what the store holds at that moment.
func TestARecordIsRemovedOnlyWhereItMayBe(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		pending := aCredentialRecord(t, "Etheirs", "waits", "pending_inbound")
		save(t, s, pending)
		for i := 0; i < 2; i++ {
			if err := s.AcceptCredential(pending.SAID); err != nil || kept(t, s, pending.SAID).Status != "received" {
				t.Fatalf("accepting it: %v", err)
			}
		}
		if err := s.RejectCredential(pending.SAID); !errors.Is(err, ErrCredentialNotWaiting) {
			t.Errorf("rejecting one accepted: %v", err)
		}
		if err := s.DeleteCredential(pending.SAID); err != nil {
			t.Errorf("deleting one received: %v", err)
		}
		for _, do := range []func(string) error{s.AcceptCredential, s.RejectCredential, s.DeleteCredential} {
			if err := do(pending.SAID); !errors.Is(err, ErrCredentialNotHeld) {
				t.Errorf("one not held: %v", err)
			}
		}
		withdrawn := aCredentialRecord(t, "Etheirs", "withdrawn", "withdrawing")
		anchored := aCredentialRecord(t, "Etheirs", "anchored", "issued")
		anchored.IxnSAID = "Eixn"
		for _, rec := range []CredentialRecord{withdrawn, anchored} {
			save(t, s, rec)
			if err := s.DeleteCredential(rec.SAID); !errors.Is(err, ErrCredentialRecordStays) {
				t.Errorf("deleting %s: %v", rec.Status, err)
			}
			if err := s.AcceptCredential(rec.SAID); !errors.Is(err, ErrCredentialNotWaiting) {
				t.Errorf("accepting %s: %v", rec.Status, err)
			}
			if now := kept(t, s, rec.SAID); now != rec {
				t.Errorf("it became %+v", now)
			}
		}
	})
}

// Each identity kept here keeps the records of what it issued.
func TestEachIdentityKeptHereKeepsWhatItIssued(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, sql := range []string{
		`INSERT INTO identity (aid, public_key, next_key_digest, created) VALUES ('Eroot', '', '', '')`,
		`INSERT INTO machine_owner_identities (aid, key_index) VALUES ('Eowner', 0)`,
		`INSERT INTO contacts (aid, relationship_aid) VALUES ('Econtact', 'Ewithacontact')`,
	} {
		if _, err := s.db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	for _, issuer := range []string{"Eroot", "Eowner", "Ewithacontact"} {
		rec := aCredentialRecord(t, issuer, "issued here", "issued")
		save(t, s, rec)
		asItStood(t, s, rec)
		for _, do := range []func(string) error{s.RejectCredential, s.DeleteCredential} {
			if err := do(rec.SAID); !errors.Is(err, ErrCredentialRecordStays) && !errors.Is(err, ErrCredentialNotWaiting) {
				t.Errorf("%s: %v", issuer, err)
			}
		}
		if err := s.UpdateCredentialStatus(rec.SAID, "revoked"); err != nil || kept(t, s, rec.SAID).Status != "revoked" {
			t.Errorf("%s withdrawing it: %v", issuer, err)
		}
	}
}

// A database put back as it was has its own records as they were, one whose
// contents its identifier does not name included.
func TestADatabasePutBackHasItsOwnCredentialRecords(t *testing.T) {
	s, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rec := CredentialRecord{SAID: "Eunnamed", IssuerAID: "Etheirs", AcdcJson: "x", Status: "received", Format: "acdc"}
	asItStood(t, s, rec)
	if err := s.PutBack(snapshotOf(t, s)); err != nil {
		t.Fatal(err)
	}
	if now := kept(t, s, rec.SAID); now != rec {
		t.Fatalf("it is %+v", now)
	}
	if err := s.ResetAll(); err != nil {
		t.Fatal(err)
	}
	if all, err := s.GetCredentials(); err != nil || len(all) != 0 {
		t.Fatalf("a store that was reset holds %+v (%v)", all, err)
	}
}

// Only a credential issued here is withdrawn: not one received, waiting, or
// said by its record alone to be in force.
func TestOnlyACredentialIssuedHereIsWithdrawn(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		for _, status := range []string{"pending_inbound", "received", "unchecked", "issued", "revoked"} {
			rec := aCredentialRecord(t, "Etheirs", "theirs "+status, status)
			asItStood(t, s, rec)
			for _, next := range []string{"revoked", "withdrawing", "superseded", "discarded"} {
				if err := s.UpdateCredentialStatus(rec.SAID, next); !errors.Is(err, ErrCredentialNotIssuedHere) {
					t.Errorf("%s made %s: %v", status, next, err)
				}
			}
			for _, next := range []string{"issued", "received", "valid", ""} {
				if err := s.UpdateCredentialStatus(rec.SAID, next); err == nil {
					t.Errorf("%s made %q", status, next)
				}
			}
			own := rec
			own.Status, own.IssuerAID, own.IxnSAID = "revoked", "Etheirs", ""
			if status == "received" {
				if err := s.SaveCredential(own); err != nil {
					t.Error(err)
				}
			}
			if now := kept(t, s, rec.SAID); now != rec {
				t.Errorf("%s became %+v", status, now)
			}
		}
	})
}

// A received credential naming an identity kept here as its issuer is taken in
// only where that identity's key log anchors it, and counts as issued here then.
func TestAReceivedCredentialOfAnIdentityKeptHereIsInItsLog(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		inTheLog := aCredentialRecord(t, "Eown", "in the log", "received")
		issuerKeptHere(t, s, "Eown", inTheLog.SAID)
		document := CredentialRecord{SAID: "Edocument", IssuerAID: "Eown", AcdcJson: `{"@context":[],"d":"Edocument","i":"Eown"}`,
			Status: "received", Format: "w3c_vc"}
		absent := aCredentialRecord(t, "Eown", "not in the log", "received")
		for _, rec := range []CredentialRecord{document, absent} {
			if _, err := s.ReceiveCredential(rec); !errors.Is(err, ErrNotInItsIssuersLog) {
				t.Errorf("%s: %v", rec.Format, err)
			}
			// Told by a caller to be nobody's, a document that names one is refused too.
			rec.IssuerAID = ""
			if _, err := s.ReceiveCredential(rec); !errors.Is(err, ErrNotItsIdentifier) {
				t.Errorf("%s under no issuer: %v", rec.Format, err)
			}
			// On record all the same, it is removed and not withdrawn.
			rec.IssuerAID = "Eown"
			asItStood(t, s, rec)
			if err := s.UpdateCredentialStatus(rec.SAID, "revoked"); !errors.Is(err, ErrCredentialNotIssuedHere) {
				t.Errorf("%s withdrawn: %v", rec.Format, err)
			}
			if err := s.DeleteCredential(rec.SAID); err != nil {
				t.Errorf("%s removed: %v", rec.Format, err)
			}
		}
		given := inTheLog
		given.IxnSAID, given.RegistrySAID, given.IssSAID = "Eixn", "Eregistry", "Eiss"
		if _, err := s.ReceiveCredential(given); err != nil {
			t.Fatal(err)
		}
		if now := kept(t, s, inTheLog.SAID); now != inTheLog {
			t.Errorf("what only its issuer records was taken from whoever gave it: %+v", now)
		}
		if err := s.DeleteCredential(inTheLog.SAID); !errors.Is(err, ErrCredentialRecordStays) {
			t.Errorf("removed: %v", err)
		}
		if err := s.UpdateCredentialStatus(inTheLog.SAID, "revoked"); err != nil {
			t.Errorf("withdrawn: %v", err)
		}
	})
}

// "v", "d" and "@context" are read by those names exactly, each given once.
func TestADocumentIsReadByExactNames(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		acdc := aCredentialRecord(t, "Etheirs", "theirs", "received")
		raw, _ := base64.StdEncoding.DecodeString(acdc.AcdcJson)
		altered := strings.Replace(string(raw), `"says":"theirs"`, `"says":"altered"`, 1)
		for _, added := range []string{`"@context":[],"V":"x"`, `"@context":[],"v":"x"`, `"@context":[],"\u0076":"x"`, `"@Context":[],"V":"x"`,
			`"@context":[],"D":"x"`, `"@context":null,"v":"x"`} {
			rec := acdc
			rec.AcdcJson = strings.TrimSuffix(altered, "}") + "," + added + "}"
			if _, err := s.ReceiveCredential(rec); !errors.Is(err, ErrNotItsIdentifier) {
				t.Errorf("%s: %v", added, err)
			}
		}
		for _, contents := range []string{`{"@Context":[],"d":"Ed"}`, `{"@context":null,"d":"Ed"}`, `{"@context":[],"D":"Ed"}`,
			`{"@context":[],"d":"Ed","d":"Ed"}`, `{"@context":[],"d":"Ed"} x`, `["@context"]`, `{"@context":[],"d":"Ed","i":"Eother"}`} {
			rec := CredentialRecord{SAID: "Ed", IssuerAID: "Etheirs", AcdcJson: contents, Status: "received"}
			if _, err := s.ReceiveCredential(rec); !errors.Is(err, ErrNotItsIdentifier) {
				t.Errorf("%s: %v", contents, err)
			}
		}
	})
}

// A credential handed in as JSON laid out for reading is that credential, and is
// kept as its issuer wrote it.
func TestACredentialLaidOutForReadingIsChecked(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		rec := aCredentialRecord(t, "Etheirs", "a  \u00e9 <b> name", "received")
		raw, _ := base64.StdEncoding.DecodeString(rec.AcdcJson)
		var laidOut bytes.Buffer
		if err := json.Indent(&laidOut, raw, "", "  "); err != nil {
			t.Fatal(err)
		}
		given := rec
		given.AcdcJson = laidOut.String() + "\n"
		if _, err := s.ReceiveCredential(given); err != nil {
			t.Fatal(err)
		}
		if now := kept(t, s, rec.SAID); now.AcdcJson != string(raw) {
			t.Fatalf("it is kept as %q", now.AcdcJson)
		}
		if _, err := s.ReceiveCredential(rec); err != nil {
			t.Fatalf("given again as it was issued: %v", err)
		}
	})
}

// A restore keeps an accepted credential it cannot check, as unchecked, and says
// so. Nothing makes it any other but the credential its identifier names.
func TestARestoreKeepsWhatItCannotCheckAsUnchecked(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		genuine := aCredentialRecord(t, "Etheirs", "theirs", "received")
		rec := genuine
		rec.AcdcJson = "not what its identifier names"
		want := rec
		want.Status = CredentialUnchecked
		for i := 0; i < 2; i++ { // the database, then the section, or two restores
			if unchecked, err := s.RestoreCredential(rec); err != nil || !unchecked {
				t.Fatalf("unchecked %v, %v", unchecked, err)
			}
			if now := kept(t, s, rec.SAID); now != want {
				t.Fatalf("it is %+v", now)
			}
			rec = want
		}
		if CredentialIsKnown(want) || !CredentialIsKnown(genuine) {
			t.Error("a record that cannot be checked counts as the credential")
		}
		if err := s.AcceptCredential(rec.SAID); !errors.Is(err, ErrCredentialNotWaiting) {
			t.Errorf("accepted: %v", err)
		}
		if err := s.UpdateCredentialStatus(rec.SAID, "revoked"); !errors.Is(err, ErrCredentialNotIssuedHere) {
			t.Errorf("withdrawn: %v", err)
		}
		if err := s.SaveCredential(want); !errors.Is(err, ErrNotItsIdentifier) {
			t.Errorf("saved as unchecked with no restore: %v", err)
		}
		if _, err := s.ReceiveCredential(genuine); err != nil || kept(t, s, rec.SAID) != genuine {
			t.Errorf("the genuine one after it: %v", err)
		}
		if _, err := s.RestoreCredential(rec); !errors.Is(err, ErrAnotherCredentialHeld) || kept(t, s, rec.SAID) != genuine {
			t.Errorf("restored over the genuine one: %v", err)
		}
		waits := aCredentialRecord(t, "Etheirs", "waits", "pending_inbound")
		waits.AcdcJson = "x"
		if _, err := s.RestoreCredential(waits); !errors.Is(err, ErrNotItsIdentifier) {
			t.Errorf("one that waits: %v", err)
		}
		other := aCredentialRecord(t, "Etheirs", "other", "received")
		asItStood(t, s, CredentialRecord{SAID: other.SAID, IssuerAID: "Etheirs", AcdcJson: "x", Status: "unchecked"})
		if err := s.DeleteCredential(other.SAID); err != nil {
			t.Errorf("removed: %v", err)
		}
	})
}

// Credentials that cannot be read are not replaced by the one being kept.
func TestAFileOfCredentialsThatCannotBeReadIsNotWrittenOver(t *testing.T) {
	dir := t.TempDir()
	s, err := NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "credentials.json")
	if err := os.WriteFile(path, []byte("{damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCredential(aCredentialRecord(t, "Eown", "issued here", "issued")); err == nil {
		t.Error("it was kept over credentials that could not be read")
	}
	if now, _ := os.ReadFile(path); string(now) != "{damaged" {
		t.Errorf("the file became %q", now)
	}
}

// A credential whose revocation its issuer's key log holds is kept as revoked,
// whichever way it comes and whatever its record says, and is not accepted.
func TestWhatTheKeyLogRevokesIsKeptAsRevoked(t *testing.T) {
	ways := map[string]func(s credentialKeeper, rec CredentialRecord) error{
		"recorded": func(s credentialKeeper, rec CredentialRecord) error { return s.SaveCredential(rec) },
		"received": func(s credentialKeeper, rec CredentialRecord) error {
			rec.Status = "received"
			_, err := s.ReceiveCredential(rec)
			return err
		},
		"restored": func(s credentialKeeper, rec CredentialRecord) error {
			_, err := s.RestoreCredential(rec)
			return err
		},
	}
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		issuerKeptHere(t, s, "Eown")
		for way, bring := range ways {
			for _, holds := range []string{"nothing", "issued"} {
				rec := aCredentialRecord(t, "Eown", way+" over "+holds, "issued")
				if holds == "issued" {
					asItStood(t, s, rec)
				}
				itsLogSeals(t, s, "Eown", `{"i":"`+rec.SAID+`","s":"0","d":"`+rec.SAID+`"}`)
				itsLogSeals(t, s, "Eown", `{"i":"`+rec.SAID+`","s":"1","d":"Erevocation"}`)
				itsLogSeals(t, s, "Eown", `{"i":"Eanother","s":"0","d":"Eanother"}`)
				if err := bring(s, rec); err != nil {
					t.Fatalf("%s over %s: %v", way, holds, err)
				}
				if now := kept(t, s, rec.SAID); now.Status != "revoked" {
					t.Errorf("%s over %s: it is %s", way, holds, now.Status)
				}
			}
		}
		// Only its issuer's own log says so, and only by a later event than
		// the issuing.
		stands := aCredentialRecord(t, "Eown", "stands", "issued")
		itsLogSeals(t, s, "Eown", `{"i":"`+stands.SAID+`","s":"0","d":"`+stands.SAID+`"}`)
		itsLogSeals(t, s, "Eother", `{"i":"`+stands.SAID+`","s":"1","d":"Erevocation"}`)
		for _, seal := range notALaterEvent(stands.SAID) {
			itsLogSeals(t, s, "Eown", seal)
		}
		save(t, s, stands)
		if now := kept(t, s, stands.SAID); now != stands {
			t.Errorf("one that stands became %+v", now)
		}
		waits := aCredentialRecord(t, "Eown", "waits", "pending_inbound")
		asItStood(t, s, waits)
		itsLogSeals(t, s, "Eown", `{"i":"`+waits.SAID+`","s":"1","d":"Erevocation"}`)
		if err := s.AcceptCredential(waits.SAID); !errors.Is(err, ErrCredentialNotWaiting) || kept(t, s, waits.SAID) != waits {
			t.Errorf("accepted: %v", err)
		}
	})
}

// notALaterEvent is seals that name no later event of the credential said: with
// other names, or a place that is not a number as KERI writes one.
func notALaterEvent(said string) []string {
	seals := []string{`{"I":"` + said + `","S":"1","D":"Erevocation"}`, `{"i":"` + said + `","s":1,"d":"Erevocation"}`}
	for _, place := range []string{"", "0", "00", "01", "A", "+1", "0x1", "1 "} {
		seals = append(seals, `{"i":"`+said+`","s":"`+place+`","d":"Erevocation"}`)
	}
	return seals
}

// A seal is read by its exact names, and a place in it as KERI writes a number.
func TestASealIsReadAsItIsWritten(t *testing.T) {
	for _, seal := range notALaterEvent("Ecredential") {
		if got := LaterEventsAnchored([]json.RawMessage{json.RawMessage(seal)}); len(got) != 0 {
			t.Errorf("%s anchors a later event of %v", seal, got)
		}
	}
	for _, place := range []string{"1", "a", "10"} {
		seal := `{"i":"Ecredential","s":"` + place + `","d":"Erevocation"}`
		if got := LaterEventsAnchored([]json.RawMessage{json.RawMessage(seal)}); len(got) != 1 || got[0] != "Ecredential" {
			t.Errorf("%s anchors a later event of %v", seal, got)
		}
	}
	for seal, want := range map[string]bool{`{"d":"Ecredential"}`: true, `{"i":"Ecredential","s":"0","d":"Eiss"}`: true,
		`{"D":"Ecredential"}`: false, `{"I":"Ecredential","S":"0","D":"Eiss"}`: false} {
		var log issuersLog
		if log.read(`{"a":[`+seal+`]}`, ""); log.of("Ecredential").inItsLog != want {
			t.Errorf("%s anchors the credential: %v", seal, !want)
		}
	}
}

// A document does not take the identifier of a credential the key log anchors.
func TestADocumentDoesNotStandForACredentialInTheKeyLog(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		rec := aCredentialRecord(t, "Eown", "in the log", "issued")
		issuerKeptHere(t, s, "Eown", rec.SAID)
		document := CredentialRecord{SAID: rec.SAID, IssuerAID: "Eown", Status: "received", Format: "w3c_vc",
			AcdcJson: `{"@context":[],"d":"` + rec.SAID + `","i":"Eown"}`}
		if _, err := s.ReceiveCredential(document); !errors.Is(err, ErrNotInItsIssuersLog) {
			t.Errorf("a document under its identifier: %v", err)
		}
		if held, err := s.GetCredential(rec.SAID); held != nil || err != nil {
			t.Errorf("kept: %+v, %v", held, err)
		}
	})
}

// A credential accepted and kept laid out for reading is the one its issuer
// sends again: it stands as it was.
func TestAnAcceptedRecordLaidOutForReadingStands(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		rec := aCredentialRecord(t, "Etheirs", "theirs", "received")
		raw, _ := base64.StdEncoding.DecodeString(rec.AcdcJson)
		var laidOut bytes.Buffer
		if err := json.Indent(&laidOut, raw, "", "  "); err != nil {
			t.Fatal(err)
		}
		for _, contents := range []string{laidOut.String(), string(raw) + "\n"} {
			was := rec
			was.AcdcJson = contents
			asItStood(t, s, was)
			again := rec
			again.Status = "pending_inbound"
			if written, err := s.ReceiveCredential(again); written || err != nil {
				t.Errorf("sent again: written %v, %v", written, err)
			}
			if now := kept(t, s, rec.SAID); now != was {
				t.Errorf("sent again it became %+v", now)
			}
		}
	})
}

// A merge goes by the key logs as it leaves them: a credential the backup has as
// issued, and whose revocation is in the log that comes with it or in the one
// held here, is revoked after it. The issuer is this identity, or the
// identifier it uses with a contact.
func TestAMergeKeepsWhatTheKeyLogRevokesAsRevoked(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	chain := foundingprooftest.Of(seed)
	own := foundingprooftest.Founded(chain, false)
	ofOwn, ofContact := aCredentialRecord(t, own.AID, "own", "issued"), aCredentialRecord(t, "Epairwise", "with a contact", "issued")
	stands := aCredentialRecord(t, own.AID, "stands", "issued")
	revoked := foundingprooftest.Founded(chain, false).RotateOwn(chain, 1)
	revoked.AID = ofOwn.SAID // so that its event 1 is a later event of the credential
	own.Anchor(revoked, 1, chain, 0)
	holding := func() *SQLiteStore {
		_, s := openStore(t)
		if err := s.SaveRestoredIdentity(eventsOf(own), IdentityState{AID: own.AID, EventCount: 2}, proofOf(t, devicekind.PersonsDevice, seed, own)); err != nil {
			t.Fatal(err)
		}
		issuerKeptHere(t, s, "Epairwise")
		itsLogSeals(t, s, "Epairwise", `{"i":"`+ofContact.SAID+`","s":"1","d":"Erevocation"}`)
		return s
	}
	from := holding()
	for _, rec := range []CredentialRecord{ofOwn, ofContact, stands} {
		asItStood(t, from, rec)
	}
	backup := snapshotOf(t, from)
	_, empty := openStore(t)
	for where, into := range map[string]*SQLiteStore{"onto a new device": empty, "in place": holding()} {
		if _, err := into.ImportSnapshotProving(backup, SeedAndKind{Seed: seed, Kind: devicekind.PersonsDevice}); err != nil {
			t.Fatalf("%s: %v", where, err)
		}
		for rec, want := range map[CredentialRecord]string{ofOwn: "revoked", ofContact: "revoked", stands: "issued"} {
			if now := kept(t, into, rec.SAID); now.Status != want {
				t.Errorf("%s: one of %s is %s, not %s", where, rec.IssuerAID, now.Status, want)
			}
		}
	}
}

// itsLogHolds adds an event to issuer's key log as it is given: the copy kept for
// reading, and the bytes it was published as.
func itsLogHolds(t *testing.T, s credentialKeeper, issuer, forReading, published string) {
	t.Helper()
	raw := base64.StdEncoding.EncodeToString([]byte(published))
	var err error
	switch s := s.(type) {
	case *SQLiteStore:
		_, err = s.db.Exec(`INSERT INTO kel (aid, seq_num, event_type, event_json, public_key, next_key_digest, timestamp, raw_bytes_b64)
			SELECT ?1, 1 + COALESCE(MAX(seq_num), 0), 'ixn', ?2, '', '', '', ?3 FROM kel WHERE aid = ?1`, issuer, forReading, raw)
	case *FileStore:
		events, lerr := s.loadEvents()
		if lerr != nil {
			t.Fatal(lerr)
		}
		err = s.writeJSON(filepath.Join(s.dir, "kel.json"), append(events, EventRecord{AID: issuer, SequenceNumber: 1 + len(events),
			EventType: "ixn", EventJSON: forReading, RawBytesB64: raw}))
	}
	if err != nil {
		t.Fatal(err)
	}
}

// Where an event of the issuer's key log that names a credential cannot be read,
// the credential is not recorded, received, restored or accepted as in force, and
// what is held stays as it is. It is withdrawn all the same.
func TestAnEventThatCannotBeReadIsNotTakenForNoRevocation(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		issuerKeptHere(t, s, "Eown")
		issuedAs := func(says, status string) CredentialRecord {
			rec := aCredentialRecord(t, "Eown", says, status)
			itsLogSeals(t, s, "Eown", issuing(rec.SAID))
			itsLogHolds(t, s, "Eown", `{{"a":[`+revocation(rec.SAID)+`]}`, "")
			return rec
		}
		for way, bring := range map[string]func(rec CredentialRecord) error{
			"recorded": s.SaveCredential,
			"received": func(rec CredentialRecord) error {
				rec.Status = CredentialReceived
				_, err := s.ReceiveCredential(rec)
				return err
			},
			"restored": func(rec CredentialRecord) error { _, err := s.RestoreCredential(rec); return err },
		} {
			rec := issuedAs(way, "issued")
			if err := bring(rec); !errors.Is(err, ErrIssuersLogNotRead) {
				t.Errorf("%s: %v", way, err)
			}
			if now, _ := s.GetCredential(rec.SAID); now != nil {
				t.Errorf("%s: it is kept as %s", way, now.Status)
			}
			rec.Status = credentialRevoked
			if err := bring(rec); way != "received" && (err != nil || kept(t, s, rec.SAID).Status != credentialRevoked) {
				t.Errorf("%s as withdrawn: %v", way, err)
			}
		}
		waits := issuedAs("waits", CredentialPendingInbound)
		asItStood(t, s, waits)
		if err := s.AcceptCredential(waits.SAID); !errors.Is(err, ErrIssuersLogNotRead) || kept(t, s, waits.SAID) != waits {
			t.Errorf("accepted: %v", err)
		}
		stood := issuedAs("in force", "issued")
		asItStood(t, s, stood)
		if err := s.UpdateCredentialStatus(stood.SAID, credentialRevoked); err != nil || kept(t, s, stood.SAID).Status != credentialRevoked {
			t.Errorf("withdrawn: %v", err)
		}
		// An event that cannot be read says nothing of a credential it does not name.
		another := aCredentialRecord(t, "Eown", "another", "issued")
		save(t, s, another)
	})
}

// An event whose copy for reading is empty or cut short is read from the bytes it
// was published as.
func TestAnEventIsReadFromWhatWasPublished(t *testing.T) {
	inBothStores(t, func(t *testing.T, s credentialKeeper) {
		issuerKeptHere(t, s, "Eown")
		for what, forReading := range map[string]string{"empty": "", "cut short": `{"t":"ixn","a":[`} {
			rec := aCredentialRecord(t, "Eown", what, "issued")
			itsLogSeals(t, s, "Eown", issuing(rec.SAID))
			itsLogHolds(t, s, "Eown", forReading, `{"t":"ixn","i":"Eown","a":[`+revocation(rec.SAID)+`]}`)
			if _, err := s.RestoreCredential(rec); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if now := kept(t, s, rec.SAID); now.Status != credentialRevoked {
				t.Errorf("%s: it is %s", what, now.Status)
			}
		}
	})
}

// What a merge does not bring back for that reason it names, and it brings back
// the rest.
func TestAMergeNamesWhatItCouldNotJudge(t *testing.T) {
	_, from := openStore(t)
	_, into := openStore(t)
	notJudged, stands := aCredentialRecord(t, "Eown", "not judged", "issued"), aCredentialRecord(t, "Eown", "stands", "issued")
	for _, rec := range []CredentialRecord{notJudged, stands} {
		asItStood(t, from, rec)
	}
	issuerKeptHere(t, into, "Eown", stands.SAID)
	itsLogHolds(t, into, "Eown", `{{"a":[`+revocation(notJudged.SAID)+`]}`, "")
	report, err := into.ImportSnapshotProving(snapshotOf(t, from), SeedAndKind{})
	if err != nil {
		t.Fatal(err)
	}
	if named := report.Credentials.LogNotRead; len(named) != 1 || named[0] != notJudged.SAID {
		t.Errorf("it names %v", named)
	}
	if now, _ := into.GetCredential(notJudged.SAID); now != nil {
		t.Errorf("it is kept as %s", now.Status)
	}
	if now := kept(t, into, stands.SAID); now.Status != "issued" {
		t.Errorf("the one that stands is %s", now.Status)
	}
}
