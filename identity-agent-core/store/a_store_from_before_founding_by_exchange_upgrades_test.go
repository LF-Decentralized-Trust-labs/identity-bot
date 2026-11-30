package store

import (
	"slices"
	"testing"
)

// A store at migration 63 that already holds an identity and machines its
// owner's device adopted upgrades to 64 with every row intact: the identity
// keeps deriving as before (no founding salt), and every machine recorded
// before reads as named and not anchored, which nothing treats as owned.
func TestAStoreFromBeforeFoundingByExchangeUpgrades(t *testing.T) {
	dir := t.TempDir()
	real := identityMigrations
	identityMigrations = slices.DeleteFunc(slices.Clone(real), func(m struct {
		Version     int
		Description string
		SQL         string
	}) bool {
		return m.Version >= 64
	})
	old, err := NewSQLiteStore(dir)
	identityMigrations = real
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.Exec(`INSERT INTO identity (rowid, aid, public_key, next_key_digest, created, event_count,
		derivation_index, key_generation) VALUES (1, 'EThePersonsIdentity', 'DKey', 'ENext', 'then', 3, 0, 2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.Exec(`INSERT INTO adopted_agents (aid, signs_as_aid, url, kind, owner_aid, owner_index)
		VALUES ('EOldMachine', 'EOldMachineSigns', 'https://old.example', 'individual', 'EOwnerOfIt', 7)`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	upgraded, err := NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	id, err := upgraded.GetIdentity()
	if err != nil || id == nil || id.AID != "EThePersonsIdentity" || id.KeyGeneration != 2 || id.EventCount != 3 || len(id.FoundingSalt) != 0 {
		t.Fatalf("the identity did not come through the upgrade intact: %+v %v", id, err)
	}
	agents, err := upgraded.ListAdoptedAgents()
	if err != nil || len(agents) != 1 {
		t.Fatalf("the machines did not come through the upgrade: %v %v", agents, err)
	}
	a := agents[0]
	if a.SignsAsAID != "EOldMachineSigns" || a.OwnerAID != "EOwnerOfIt" || a.OwnerIndex != 7 || a.Standing != "" {
		t.Fatalf("the machine recorded before reads as %+v; it is named and not anchored", a)
	}
	if _, err := upgraded.LiveFoundingExchange(); err != ErrNoSuchExchange {
		t.Fatalf("an upgraded store holds a founding exchange: %v", err)
	}
	// The identity it holds is saved again as before.
	if err := upgraded.SaveIdentity(*id); err != nil {
		t.Fatalf("an upgraded identity cannot be saved: %v", err)
	}
}
