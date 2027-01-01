package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/store"
)

// aCredentialFor is a credential issuer made out to holder, or to nobody where
// holder is empty.
func aCredentialFor(t *testing.T, issuer, holder, says string) store.CredentialRecord {
	t.Helper()
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: "Eschema", Issuer: issuer, Recipient: holder,
		Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","says":"` + says + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	return store.CredentialRecord{SAID: cred.SAID, IssuerAID: issuer, AcdcJson: base64.StdEncoding.EncodeToString(raw), CredentialType: "employment"}
}

// A contact sends Ann credentials through the ordinary envelope. The one made
// out to Ann, and one made out to nobody, wait for Ann's answer. The one made
// out to somebody else is not kept, so Ann is never asked to accept it as
// theirs.
func TestACredentialMadeOutToSomebodyElseIsNotKeptAsOnesOwn(t *testing.T) {
	m := newMessaging(t)
	m.anchored(t)
	for _, c := range []struct {
		to, holder string
		kept       bool
	}{
		{"the person it is sent to", m.receiverAID, true},
		{"nobody", "", true},
		{"somebody else", "Esomebodyelse", false},
		{"the one who sends it", m.senderAID, false},
	} {
		cred := aCredentialFor(t, m.senderAID, c.holder, c.to)
		if err := m.sender.SendCredential(m.senderAID, m.receiverAID, cred); err != nil {
			t.Fatalf("made out to %s: it did not arrive: %v", c.to, err)
		}
		got, err := m.receiver.DataStore.GetCredential(cred.SAID)
		if err != nil {
			t.Fatal(err)
		}
		if (got != nil) != c.kept {
			t.Errorf("made out to %s: kept %v, want %v", c.to, got != nil, c.kept)
		}
		if got != nil && c.holder != "" && got.HolderAID != c.holder {
			t.Errorf("made out to %s: its holder is recorded as %q, and it names %q", c.to, got.HolderAID, c.holder)
		}
	}
}

// One taken in by hand is kept with the holder it names, never as made out to
// whoever took it in.
func TestACredentialTakenInByHandKeepsTheHolderItNames(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	cred := aCredentialFor(t, "Eissuer", "Esomebodyelse", "by hand")
	raw, _ := base64.StdEncoding.DecodeString(cred.AcdcJson)
	if rec := asksTheCore(s, http.MethodPost, "/api/credentials/receive", map[string]any{"acdc_json": string(raw)}); rec.Code != http.StatusCreated {
		t.Fatalf("it was not taken in: %d %s", rec.Code, rec.Body)
	}
	if got := held(t, s, cred.SAID); got.HolderAID != "Esomebodyelse" {
		t.Errorf("its holder is recorded as %q, and it names %q", got.HolderAID, "Esomebodyelse")
	}
}

// A holder written as anything but an identifier is not the same as none, sent by
// a contact or taken in by hand. One accepted before that was so is put back from
// a backup as not checked.
func TestACredentialWithAHolderThatIsNoIdentifierIsNotKept(t *testing.T) {
	m := newMessaging(t)
	m.anchored(t)
	for _, holder := range []string{`["Eben"]`, `{"id":"Eben"}`, `7`, `null`} {
		raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: "Eschema", Issuer: m.senderAID,
			Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","i":` + holder + `}`)})
		if err != nil {
			t.Fatal(err)
		}
		cred, err := keri.VerifyCredential(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.sender.SendCredential(m.senderAID, m.receiverAID, store.CredentialRecord{SAID: cred.SAID,
			IssuerAID: m.senderAID, AcdcJson: base64.StdEncoding.EncodeToString(raw)}); err != nil {
			t.Fatalf("%s: it did not arrive: %v", holder, err)
		}
		if got, err := m.receiver.DataStore.GetCredential(cred.SAID); err != nil || got != nil {
			t.Errorf("made out to %s: kept %+v (%v)", holder, got, err)
		}
		if rec := asksTheCore(m.receiver, http.MethodPost, "/api/credentials/receive", map[string]any{"acdc_json": string(raw)}); rec.Code != http.StatusBadRequest {
			t.Errorf("made out to %s, by hand: answered %d", holder, rec.Code)
		}
		if unchecked, err := m.receiver.DataStore.RestoreCredential(store.CredentialRecord{SAID: cred.SAID, IssuerAID: m.senderAID,
			AcdcJson: base64.StdEncoding.EncodeToString(raw), Status: store.CredentialReceived}); err != nil || !unchecked {
			t.Errorf("made out to %s, from a backup: unchecked %v, %v", holder, unchecked, err)
		}
	}
}

// A backup made before the holder was read from the contents says it is the
// receiver's own. Put back, it has the holder it names.
func TestARestoredCredentialKeepsTheHolderItNames(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	for _, status := range []string{store.CredentialReceived, store.CredentialPendingInbound} {
		rec := aCredentialFor(t, "Eissuer", "Esomebodyelse", "from a backup, "+status)
		rec.HolderAID, rec.Status = s.thisIdentityAgentsIdentifier(), status
		if unchecked, err := s.DataStore.RestoreCredential(rec); err != nil || unchecked {
			t.Fatalf("%s: restoring it: unchecked %v, %v", status, unchecked, err)
		}
		if got := held(t, s, rec.SAID); got.HolderAID != "Esomebodyelse" {
			t.Errorf("%s: its holder is recorded as %q", status, got.HolderAID)
		}
	}
}
