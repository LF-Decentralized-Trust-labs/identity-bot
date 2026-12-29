package server

import (
	"encoding/base64"
	"strings"
	"testing"

	"identity-agent-core/internal/coretypes"

	keri "github.com/grapeid/keri-go"
)

// An AI agent with nothing chosen for it is made and granted like any other:
// its grant says it may invoke nothing, and no list is left out that a reader
// could take for "no limit".
func TestAnAIAgentIsGrantedNoCapability(t *testing.T) {
	s := appWorld(t)
	a, err := s.assetHandler.ProvisionAgentAsset("Writer", nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	said, err := s.issueCapabilityGrant(a, coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil {
		t.Fatalf("the grant is not kept: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(rec.AcdcJson)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cred.Attributes), `"capabilities":[]`) {
		t.Fatalf("the grant does not say it holds no capability: %s", cred.Attributes)
	}
}
