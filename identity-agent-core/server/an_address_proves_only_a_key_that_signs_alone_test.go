package server

import (
	"encoding/base64"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// An address proves it holds an identity's key only where the identity's log
// names one key that signs for it alone. A log whose keys sign only together
// names none, so no address is asked anything: the device refuses before it
// sends a challenge. Fails with the refusal switched off (the device asks the
// address, and the answer is a failure to reach it rather than this refusal).
func TestAnAddressProvesNoKeyForALogWhoseKeysSignOnlyTogether(t *testing.T) {
	a, b := aSigner{seed: seedOf(31)}, aSigner{seed: seedOf(32)}
	na, _ := keri.NextDigest(aSigner{seed: seedOf(33)}.key())
	nb, _ := keri.NextDigest(aSigner{seed: seedOf(34)}.key())
	zero := 0
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: []string{a.key(), b.key()}, NextDigests: []string{na, nb},
		Toad: &zero, Isith: []byte(`"2"`), Nsith: []byte(`"2"`)})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	records := []map[string]interface{}{{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw)}}
	err = addressProvesTheKey(restoreHTTP, "http://127.0.0.1:1", ev.Identifier, records)
	if err == nil || !strings.Contains(err.Error(), "names no one key that signs for it") {
		t.Fatalf("an address was asked to prove a key of a log whose keys sign only together: %v", err)
	}
}
