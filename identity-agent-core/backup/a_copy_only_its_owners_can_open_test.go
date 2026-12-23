package backup

import (
	"errors"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/store"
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
	svc := aServiceOnAPersonsDevice(t.TempDir(), nil)
	if _, err := svc.ExportForTheOwnersDevice(NobodyAsked); !errors.Is(err, ErrNoOwnerToSealTo) {
		t.Fatalf("a machine with no owner's key made a copy: %v", err)
	}
}

// The bytes about to be handed over are what is checked: they must be a
// complete archive, one only an owner opens, and one its identity signed.
func TestTheOwnersCopyIsCheckedFromTheBytesSent(t *testing.T) {
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	anIdentityFoundedFrom(t, st, devicekind.Machine, theMachinesSeed())
	signer := signingAs(st, theMachinesSeed())
	c := (&Collector{DataDir: t.TempDir(), Store: st})
	seed, err := MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := DeriveSealPublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	opts := DefaultCollectOptions([]string{TierCritical})
	archive := func(req ExportRequest) []byte {
		t.Helper()
		r, err := c.CreateArchive(opts, req)
		if err != nil {
			t.Fatal(err)
		}
		return r.Bytes
	}
	sealedFull := archive(ExportRequest{SnapshotType: SnapshotFull, SealToPublicKeys: [][]byte{owner}, ArchiveSigner: signer})
	sealedDelta := archive(ExportRequest{SnapshotType: SnapshotDelta, SealToPublicKeys: [][]byte{owner}, ArchiveSigner: signer})
	withSeed := archive(ExportRequest{SnapshotType: SnapshotFull, BIP39Seed: seed, SealToPublicKeys: [][]byte{owner}, ArchiveSigner: signer})
	notSigned := archive(ExportRequest{SnapshotType: SnapshotFull, SealToPublicKeys: [][]byte{owner}})

	if err := checkTheOwnersCopyInBytes(sealedFull, signer); err != nil {
		t.Fatalf("a complete archive sealed to the owner was refused: %v", err)
	}
	if err := checkTheOwnersCopyInBytes(nil, signer); !errors.Is(err, ErrNotComplete) {
		t.Fatalf("nothing at all was accepted: %v", err)
	}
	if err := checkTheOwnersCopyInBytes(sealedDelta, signer); !errors.Is(err, ErrNotComplete) {
		t.Fatalf("a delta was accepted: %v", err)
	}
	if err := checkTheOwnersCopyInBytes(withSeed, signer); !errors.Is(err, ErrOpenableWithoutTheOwner) {
		t.Fatalf("an archive a seed opens was accepted: %v", err)
	}
	if err := checkTheOwnersCopyInBytes(notSigned, signer); !errors.Is(err, ErrArchiveNotSigned) {
		t.Fatalf("a complete archive its identity did not sign was accepted: %v", err)
	}
	if err := checkTheOwnersCopyInBytes(sealedFull[:6], signer); !errors.Is(err, ErrNotComplete) {
		t.Fatalf("a cut-off archive was accepted: %v", err)
	}
}
