package server

import (
	"encoding/json"
	"testing"
)

// withEventJSON is an owner's log as its sender might write it: the signed
// bytes as they are, and beside each a text claiming another threshold.
func withEventJSON(t *testing.T, real []map[string]interface{}, kt string) []map[string]interface{} {
	t.Helper()
	forged := make([]map[string]interface{}, len(real))
	for i, rec := range real {
		raw, _ := json.Marshal(rec)
		var cp map[string]interface{}
		_ = json.Unmarshal(raw, &cp)
		cp["event_json"] = `{"t":"icp","kt":` + kt + `}`
		forged[i] = cp
	}
	return forged
}

// The threshold an owner's signatures are judged against is read from the
// signed bytes of the owner's log, never from text its sender writes beside
// them: a correct signature under a one-key log is accepted whatever that text
// claims, and no signature is accepted whatever it claims.
func TestAnOwnersThresholdIsReadFromTheSignedBytes(t *testing.T) {
	w := aCheckOfABackup(t)
	x, err := w.owner.ownerIdentityOf(w.aid)
	if err != nil {
		t.Fatal(err)
	}
	real := w.owner.ownerRecords(x.AID)
	text := []byte(`{"a":"b"}`)
	sig, err := w.owner.signIndexedAsOwnerIdentity(x, text)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyOwnerSignatures(x.AID, real, text, []string{sig}); err != nil {
		t.Fatalf("a correct signature under the real log: %v", err)
	}
	if err := verifyOwnerSignatures(x.AID, withEventJSON(t, real, `"2"`), text, []string{sig}); err != nil {
		t.Fatalf("a text beside the signed bytes raised the threshold: %v", err)
	}
	for _, kt := range []string{`"0"`, `0`, `[]`, `[["0"]]`, `""`, `null`} {
		if err := verifyOwnerSignatures(x.AID, withEventJSON(t, real, kt), text, nil); err == nil {
			t.Errorf("no signatures were accepted where the text beside the signed bytes says kt=%s", kt)
		}
	}
}
