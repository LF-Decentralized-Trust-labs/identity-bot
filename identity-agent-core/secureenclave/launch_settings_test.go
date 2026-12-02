package secureenclave

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

type launchSettingsVectors struct {
	Accepted struct {
		Production  []string `json:"production"`
		Development []string `json:"development"`
	} `json:"accepted"`
	Policies []struct {
		Policy      string `json:"policy"`
		Production  bool   `json:"production"`
		Development bool   `json:"development"`
		What        string `json:"what"`
	} `json:"policies"`
	MigrationAgentIDs []struct {
		ID       string `json:"id"`
		NamesOne bool   `json:"names_one"`
		What     string `json:"what"`
	} `json:"migration_agent_ids"`
}

func theLaunchSettingsVectors(t *testing.T) launchSettingsVectors {
	t.Helper()
	raw, err := os.ReadFile("launch-settings-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v launchSettingsVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Policies) == 0 || len(v.MigrationAgentIDs) == 0 {
		t.Fatal("the vector file holds no cases")
	}
	return v
}

func policyOf(t *testing.T, s string) uint64 {
	t.Helper()
	p, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
	if err != nil {
		t.Fatalf("policy %q: %v", s, err)
	}
	return p
}

// The list in the code is the list in the vector file, value for value, so a
// value added to one and not the other fails here (and in the Dart package's
// test of the same file).
func TestTheAcceptedLaunchPoliciesAreTheOnesInTheVectorFile(t *testing.T) {
	v := theLaunchSettingsVectors(t)
	for _, realm := range []struct {
		name string
		dev  bool
		want []string
	}{{"production", false, v.Accepted.Production}, {"development", true, v.Accepted.Development}} {
		got := AcceptedLaunchPolicies(realm.dev)
		if len(got) != len(realm.want) {
			t.Fatalf("%s accepts %d values, the vector file lists %d", realm.name, len(got), len(realm.want))
		}
		for i, w := range realm.want {
			if got[i] != policyOf(t, w) {
				t.Errorf("%s value %d = %#x, the vector file says %s", realm.name, i, got[i], w)
			}
		}
	}
}

func TestAnOwnerAcceptsOnlyAListedLaunchPolicy(t *testing.T) {
	for _, c := range theLaunchSettingsVectors(t).Policies {
		p := policyOf(t, c.Policy)
		if got := LaunchPolicyAccepted(p, false); got != c.Production {
			t.Errorf("production, %s (%s): accepted = %v, want %v", c.Policy, c.What, got, c.Production)
		}
		if got := LaunchPolicyAccepted(p, true); got != c.Development {
			t.Errorf("development, %s (%s): accepted = %v, want %v", c.Policy, c.What, got, c.Development)
		}
	}
}

// Every single bit added to, or taken from, an accepted value is refused, so a
// bit a later firmware defines cannot pass by default.
func TestALaunchPolicyOneBitFromAnAcceptedOneIsRefused(t *testing.T) {
	for _, dev := range []bool{false, true} {
		for _, accepted := range AcceptedLaunchPolicies(dev) {
			for bit := 0; bit < 64; bit++ {
				p := accepted ^ (1 << bit)
				if LaunchPolicyAccepted(p, dev) && !isListed(AcceptedLaunchPolicies(dev), p) {
					t.Errorf("dev=%v: %#x, one bit from %#x, was accepted", dev, p, accepted)
				}
			}
		}
	}
	// No value is accepted by both realms: that is what keeps them apart.
	for _, p := range AcceptedLaunchPolicies(false) {
		if LaunchPolicyAccepted(p, true) {
			t.Errorf("%#x is accepted by a production owner and a development owner", p)
		}
	}
}

func isListed(xs []uint64, x uint64) bool {
	for _, y := range xs {
		if x == y {
			return true
		}
	}
	return false
}

func TestAReportThatNamesAMigrationAgentIsRefused(t *testing.T) {
	for _, c := range theLaunchSettingsVectors(t).MigrationAgentIDs {
		id, err := hex.DecodeString(c.ID)
		if err != nil || len(id) != 32 {
			t.Fatalf("id %q is not 32 bytes of hex", c.ID)
		}
		raw := buildReport(nil)
		copy(raw[offReportIDMA:], id)
		p, err := ParseSNPReport(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.NamesAMigrationAgent(); got != c.NamesOne {
			t.Errorf("%s: names a migration agent = %v, want %v", c.What, got, c.NamesOne)
		}
		if refused := p.LaunchSettingsRefused(false) != nil; refused != c.NamesOne {
			t.Errorf("%s: refused = %v, want %v", c.What, refused, c.NamesOne)
		}
	}
}

// The field is read from where the hardware writes it: a report whose
// neighbouring fields are filled and whose own field is empty names none.
func TestTheMigrationAgentsIDIsReadFromItsOwnField(t *testing.T) {
	raw := buildReport(nil)
	for i := 0x140; i < 0x160; i++ { // REPORT_ID, the field before
		raw[i] = 0xA5
	}
	binary.LittleEndian.PutUint64(raw[0x180:], 0x0900000000001515) // REPORTED_TCB, the field after
	p, err := ParseSNPReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.NamesAMigrationAgent() {
		t.Fatal("the neighbouring fields were read as a migration agent's id")
	}
	raw[0x160] = 1
	if p, _ = ParseSNPReport(raw); !p.NamesAMigrationAgent() {
		t.Fatal("the first byte of the field was not read")
	}
	raw[0x160], raw[0x17F] = 0, 1
	if p, _ = ParseSNPReport(raw); !p.NamesAMigrationAgent() {
		t.Fatal("the last byte of the field was not read")
	}
}

// A development attestation report is launched with a setting a development
// owner accepts and a production owner does not.
func TestADevelopmentReportsLaunchSettingsAreDevelopmentOnly(t *testing.T) {
	raw, err := GenerateDevSNPReport("a value", make([]byte, MeasurementSize))
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseSNPReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.LaunchSettingsRefused(true); err != nil {
		t.Errorf("a development owner refused a development report: %v", err)
	}
	if p.LaunchSettingsRefused(false) == nil {
		t.Error("a production owner accepted a development report's launch settings")
	}
}
