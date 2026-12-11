package backup

import (
	"errors"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/store"
	"identity-agent-core/store/storetest"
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

// aFoundedIdentity gives st an identity of its own, as a person's device
// founds one from its root seed, with a key log that verifies: a backup is of
// a founded Identity Agent, and one with none takes no backup. An archive is
// signed at the end of that key log.
func aFoundedIdentity(t *testing.T, st *store.SQLiteStore) *storetest.Founded {
	t.Helper()
	return anIdentityFoundedFrom(t, st, devicekind.PersonsDevice, thePersonsSeed())
}

// An Identity Agent with no identity of its own, or one being founded, takes
// no backup and no export; one with an identity, such as a person's phone,
// does.
func TestOnlyAFoundedIdentityAgentTakesABackup(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := aServiceOnAPersonsDevice(dir, st)
	if !svc.BeingFounded() {
		t.Fatal("an Identity Agent with no identity reads as founded")
	}
	if _, err := svc.Export("", "", dir+"/a.iab", nil); !errors.Is(err, ErrBeingFounded) {
		t.Fatalf("an Identity Agent with no identity exported: %v", err)
	}
	aFoundedIdentity(t, st)
	if svc.BeingFounded() {
		t.Fatal("an Identity Agent with an identity reads as being founded")
	}
}
