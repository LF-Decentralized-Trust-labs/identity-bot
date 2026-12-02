package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// The environment a test in another language sets to have this test binary
// commit one event to a core's data directory as a build before the seed rule
// did.
const (
	earlierBuildDirEnv   = "IDENTITY_AGENT_TEST_EARLIER_BUILD_DIR"
	earlierBuildEventEnv = "IDENTITY_AGENT_TEST_EARLIER_BUILD_EVENT"
)

// TestCommitAsABuildBeforeTheSeedRuleDid is a tool, and does nothing unless
// its environment names a data directory. A device that an earlier build left
// can hold an identity its stored root seed does not make, or a key log with
// a rotation that seed does not derive: that build kept any event that was
// signed. This build keeps neither, so a test of what a client does on such a
// device (packages/agent_client runs the real binary, and checks an event
// before it signs it late) cannot make one through the routes any more.
//
// It commits the one event given, through the real commit handler, with the
// two seed checks stood down the only ways a test binary can: the founding's
// identifier is given the proof a made-up identity gets, real log or not
// (foundingproof.OfAFixtureWhateverItsLog), and the core is declared a machine, where a
// rotation's keys are not compared with the seed. The core that owns the
// directory must not be running.
func TestCommitAsABuildBeforeTheSeedRuleDid(t *testing.T) {
	dir := os.Getenv(earlierBuildDirEnv)
	if dir == "" {
		t.Skip("a tool for tests that run the real binary: " + earlierBuildDirEnv + " names no data directory")
	}
	var event struct {
		RawB64 string   `json:"raw_b64"`
		Sigs   []string `json:"sigs"`
	}
	if err := json.Unmarshal([]byte(os.Getenv(earlierBuildEventEnv)), &event); err != nil {
		t.Fatalf("%s is not an event to commit: %v", earlierBuildEventEnv, err)
	}
	raw, err := base64.StdEncoding.DecodeString(event.RawB64)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Ilk == "icp" {
		foundingproof.OfAFixtureWhateverItsLog(parsed.Identifier, parsed.Keys[0], firstOr(parsed.NextDigest))
	}
	aMachineThatMayFound(t)
	// The directory's seed was stored by the real binary, with whatever
	// wrapping that binary has. This binary reads it as stored and never
	// wraps it again: with the wrapper these tests otherwise stand, reading
	// it would rewrite it in a wrapping the real binary cannot open.
	defer secureenclave.UseSeedWrapper(seedwraptest.Wrapper{Works: false})()
	s, err := New(Config{DataDir: dir, Port: 0, EntityType: "individual", LocalOwnerSecret: testOwnerSecret,
		DeviceKind: devicekind.Machine})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	code, out := call(t, s, s.handleCommitEvent, "/api/events/commit",
		map[string]any{"raw_b64": event.RawB64, "sigs": event.Sigs})
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("the event was not committed: %d %v", code, out)
	}
}
