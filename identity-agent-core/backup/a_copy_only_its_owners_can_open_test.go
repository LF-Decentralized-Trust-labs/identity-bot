package backup

import (
	"errors"
	"testing"
)

// Any way in that does not need an owner's sealed key makes an archive one a
// carrier could open, so it is not the owner's copy.
func TestOnlyAnArchiveSealedWhollyToOwnersIsTheOwnersCopy(t *testing.T) {
	sealed := KeySlot{Type: SlotSealedX25519}
	cases := []struct {
		name string
		m    Manifest
		want bool
	}{
		{"sealed to one owner", Manifest{KeySlots: []KeySlot{sealed}}, true},
		{"sealed to two owners", Manifest{KeySlots: []KeySlot{sealed, sealed}}, true},
		{"no way in at all", Manifest{}, false},
		{"the machine's own seed beside the owner's", Manifest{KeySlots: []KeySlot{sealed, {Type: SlotSeedHD}}}, false},
		{"a passphrase beside the owner's", Manifest{KeySlots: []KeySlot{sealed, {Type: SlotPassphrase}}}, false},
		{"a guardian beside the owner's", Manifest{KeySlots: []KeySlot{sealed, {Type: SlotGuardianMS}}}, false},
		{"a second lock nobody named", Manifest{KeySlots: []KeySlot{sealed}, AndWrappedBEKB64: "x"}, false},
	}
	for _, c := range cases {
		if got := OnlyOwnersCanOpen(c.m); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A machine never given an owner's key has no owner's copy to make, and says
// so before collecting anything.
func TestAMachineWithNoOwnersKeyMakesNoOwnersCopy(t *testing.T) {
	svc := NewService(t.TempDir(), nil)
	if _, err := svc.ExportForTheOwnersDevice(); !errors.Is(err, ErrNoOwnerToSealTo) {
		t.Fatalf("a machine with no owner's key made a copy: %v", err)
	}
}
