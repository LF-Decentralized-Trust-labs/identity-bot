package drivers

import (
	"encoding/json"
	"testing"

	"identity-agent-core/iacrypto"
)

// A stage-two identity (ADR-061 section 6) is one controller's classical key
// and post-quantum key, both needed: no one key signs for it, and its record
// names its classical key. A key state handed to several owners names none.
func TestAStageTwoIdentityIsRecordedUnderItsClassicalKey(t *testing.T) {
	pq := iacrypto.CESRMLDSA65Verkey + "PostQuantumKeyStandIn"
	for _, c := range []struct {
		name string
		keys []string
		kt   string
		want string
	}{
		{"stage two, both needed", []string{"C", pq}, `"2"`, "C"},
		{"stage two, weighted, both needed", []string{"C", pq}, `["1/2","1/2"]`, "C"},
		{"one key signs alone", []string{"M", "O"}, `["1","0"]`, "M"},
		{"handed to two owners", []string{"F", "C"}, `"2"`, ""},
		{"handed to two owners, each alone", []string{"F", "C"}, `"1"`, ""},
		{"the post-quantum key alone meets it", []string{"C", pq}, `["0","1"]`, pq},
		{"either alone meets it", []string{"C", pq}, `"1"`, ""},
		{"two classical keys and a post-quantum one", []string{"F", "C", pq}, `"3"`, ""},
		{"post-quantum keys only", []string{pq, pq + "2"}, `"2"`, ""},
	} {
		if got := TheRecordedKey(c.keys, json.RawMessage(c.kt), false); got != c.want {
			t.Errorf("%s: TheRecordedKey = %q, want %q", c.name, got, c.want)
		}
	}
}

// An organisation handed over to two owners, one of whom lists the
// post-quantum key in their place (an owner at stage two), has the layout of
// a stage-two identity: one classical key and one post-quantum key that meet
// its threshold together. It is two owners' keys, not one controller's, so
// its record names no key, read from the keys or from the event's own bytes.
// Fails with a key state that names owners read as stage two: the record
// names the other owner's classical key.
func TestAKeyStateThatNamesOwnersIsNeverReadAsStageTwo(t *testing.T) {
	pq := iacrypto.CESRMLDSA65Verkey + "OwnerOnePostQuantumKey"
	for _, c := range []struct {
		keys []string
		kt   string
	}{
		{[]string{pq, "DOwnerTwoClassical"}, `"2"`},
		{[]string{pq, "DOwnerTwoClassical"}, `["1/2","1/2"]`},
		{[]string{"DOwnerOneClassical", pq}, `["1/2","1/2"]`},
	} {
		if got := TheRecordedKey(c.keys, json.RawMessage(c.kt), true); got != "" {
			t.Errorf("handed over to two owners (%v, kt %s), the record names %q as the organisation's key", c.keys, c.kt, got)
		}
		seal := func(aid string) map[string]string { return map[string]string{"i": aid, "s": "0", "d": aid} }
		raw, _ := json.Marshal(map[string]any{"v": "KERI10JSON000000_", "t": "rot", "d": "ERot", "i": "EOrg", "s": "1",
			"p": "EIcp", "kt": json.RawMessage(c.kt), "k": c.keys, "nt": "1", "n": []string{}, "bt": "0", "br": []string{},
			"ba": []string{}, "a": []any{seal("EOwnerOne00000000000000000000000000000000000"), seal("EOwnerTwo00000000000000000000000000000000000")}})
		if got := SigningKeyOfRaw(raw); got != "" {
			t.Errorf("handed over to two owners (%v, kt %s), the event's bytes record %q as the organisation's key", c.keys, c.kt, got)
		}
	}
}
