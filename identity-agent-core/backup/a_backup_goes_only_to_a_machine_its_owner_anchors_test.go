package backup

import (
	"testing"

	"identity-agent-core/store"
)

// A backup is never sent to a machine its owner's device recorded and never
// checked and anchored (ADR-087 decision 14), including a destination added
// before that rule; a machine it anchored, and a peer it founded nothing at,
// still receive it.
func TestABackupGoesOnlyToAMachineItsOwnerAnchors(t *testing.T) {
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, a := range []store.AdoptedAgent{
		{AID: "ENamed", SignsAsAID: "ENamed", URL: "https://named.example"},
		{AID: "EAnchored", SignsAsAID: "EAnchored", URL: "https://anchored.example", Standing: "anchored"},
	} {
		if err := st.SaveAdoptedAgent(a); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{Store: st}
	if err := svc.aMachineNamedNotAnchored("https://named.example"); err == nil {
		t.Fatal("a backup would go to a machine named and not anchored")
	}
	for _, url := range []string{"https://anchored.example", "https://a-peer.example"} {
		if err := svc.aMachineNamedNotAnchored(url); err != nil {
			t.Fatalf("a backup to %s was refused: %v", url, err)
		}
	}
	if n, err := (&Service{Store: st, ConfigStore: NewConfigStore(t.TempDir())}).AdoptPairedMachinesAsDestinations(); err != nil || n != 1 {
		t.Fatalf("%d machines were proposed as destinations (%v); only the anchored one may be", n, err)
	}
}
