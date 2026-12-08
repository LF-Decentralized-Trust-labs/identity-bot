package server

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// recordOf is a log record as a device or machine reads it: the event's
// published bytes.
func recordOf(t *testing.T, ev map[string]any) map[string]interface{} {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw)}
}

// A restore that goes live is refused, by the device before it approves and
// by the machine before it writes, for an identity whose key state at the tip
// names no witnesses (no_witnesses) or holds more than one key
// (more_than_one_key); an identity with one key and a witness is not.
func TestARestoreThatGoesLiveRefusesSomeKeyStates(t *testing.T) {
	icp := func(keys []string, witnesses []string) map[string]any {
		return map[string]any{"t": "icp", "s": "0", "d": "Eicp", "k": keys, "kt": "1", "b": witnesses}
	}
	rot := func(sn string, keys []string, cut, add []string) map[string]any {
		return map[string]any{"t": "rot", "s": sn, "d": "Erot" + sn, "k": keys, "kt": "1", "br": cut, "ba": add}
	}
	cases := []struct {
		name string
		log  []map[string]any
		tip  string
		want string
	}{
		{"one key, a witness", []map[string]any{icp([]string{"Dk0"}, []string{"Bw1"})}, "0", ""},
		{"no witnesses", []map[string]any{icp([]string{"Dk0"}, nil)}, "0", "no_witnesses"},
		{"every witness cut", []map[string]any{icp([]string{"Dk0"}, []string{"Bw1"}), rot("1", []string{"Dk1"}, []string{"Bw1"}, nil)}, "1", "no_witnesses"},
		{"a witness added", []map[string]any{icp([]string{"Dk0"}, nil), rot("1", []string{"Dk1"}, nil, []string{"Bw2"})}, "1", ""},
		{"owners' keys joined", []map[string]any{icp([]string{"Dk0"}, []string{"Bw1"}), rot("1", []string{"Dk1", "Downer"}, nil, nil)}, "1", "more_than_one_key"},
	}
	for _, c := range cases {
		var records []map[string]interface{}
		for _, ev := range c.log {
			records = append(records, recordOf(t, ev))
		}
		got := ""
		if rr := whatARestoreThatGoesLiveRefuses(records, c.tip, "Eapprover"); rr != nil {
			got = rr.Code
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
