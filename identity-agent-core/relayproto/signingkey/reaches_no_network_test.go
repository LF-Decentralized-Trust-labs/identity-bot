package signingkey

import (
	"os/exec"
	"strings"
	"testing"
)

// The key math imports this package, so nothing it is built from may be able
// to send or keep a key: no network, no storage, no other process.
func TestTheSigningKeyReachesNoNetworkOrStorage(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list could not list what signingkey is built from: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if dep == "net" || strings.HasPrefix(dep, "net/") || dep == "database/sql" ||
			dep == "os/exec" || strings.Contains(dep, "sqlite") ||
			strings.HasPrefix(dep, "github.com/LF-Decentralized-Trust-labs/identity-bot/") &&
				dep != "github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto/signingkey" {
			t.Errorf("signingkey depends on %s", dep)
		}
	}
}
