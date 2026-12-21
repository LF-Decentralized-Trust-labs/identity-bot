package backup

import (
	"testing"

	"identity-agent-core/storage"
)

// The storage reserve is room held back on a black box's own volume, not
// data: it is never carried, and the organisation's storage settings are.
func TestTheStorageReserveIsNotCarriedAndItsSettingsAre(t *testing.T) {
	if skipReason(storage.ReserveFile) == "" {
		t.Fatal("the storage reserve would be carried in a backup")
	}
	if why := skipReason(storage.SettingsFile); why != "" {
		t.Fatalf("the storage settings are not carried: %s", why)
	}
}
