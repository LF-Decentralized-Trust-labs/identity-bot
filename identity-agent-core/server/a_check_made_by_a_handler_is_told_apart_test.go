package server

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/asset"
)

// Two handlers make a check of their own after the gate, or beside it. Where
// it could not be made they answer 503 could_not_check too.

func TestAMessageIsNotRefusedWhereTheMachinesCannotBeRead(t *testing.T) {
	s := notifyTestServer(t)
	key := enrolledMachine(t, s, "EMACHINE")
	unreadableFile(t, filepath.Join(s.DataDir, "assets.json"))
	reopened, err := asset.NewStore(s.DataDir)
	if err == nil || reopened == nil {
		t.Fatalf("the machines can still be read, so this proves nothing: %v", err)
	}
	s.assetHandler = &asset.Handler{Store: reopened}
	rec := httptest.NewRecorder()
	s.handleAssetNotify(rec, signedNotify(t, key, "EMACHINE", notifyBody(t)))
	notReadHere(t, rec, "cannot be read")
}

func TestAPersonsConversationsAreNotRefusedWhereTheRegistryCannotBeRead(t *testing.T) {
	const route = "/api/people/me/conversations"
	w := newControllerWorld(t)
	if _, err := recordDB(t, w.s).Exec(`ALTER TABLE credential_registries RENAME TO registries_away`); err != nil {
		t.Fatal(err)
	}
	notReadHere(t, throughTheGate(t, w.s, w.ctlAID, w.ctlSeed, route), "could not be read")
}

// A grant whose record cannot be read is not said to be missing.
func TestAGrantThatCannotBeReadIsNotSaidToBeMissing(t *testing.T) {
	w := newControllerWorld(t)
	g, _, err := w.s.controllers().Get(w.ctlAID)
	if err != nil {
		t.Fatal(err)
	}
	theCredentialsAway(t, w.s)
	for name, err := range map[string]error{
		"grantStillStands": w.s.grantStillStands(g.CredentialSAID),
		"rowIsItsGrant":    w.s.rowIsItsGrant(g),
	} {
		if err == nil || !strings.Contains(err.Error(), "could not be read") {
			t.Errorf("%s says %v", name, err)
		}
	}
}
