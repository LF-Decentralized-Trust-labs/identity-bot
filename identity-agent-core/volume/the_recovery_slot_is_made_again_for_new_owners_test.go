package volume

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/volume/luks2"
	"identity-agent-core/volume/luks2/luks2test"
)

// anOwner is the private and public key of the owner whose seed is all b.
func anOwner(t *testing.T, b byte) (priv []byte, pubB64 string) {
	t.Helper()
	priv, pub, err := backup.DeriveSealKeypair(bytes.Repeat([]byte{b}, 64))
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.StdEncoding.EncodeToString(pub)
}

// theRecoveryIsDropped stands in for cryptsetup taking the slot and its record
// out, as this package's other tests stand in for it adding them.
func theRecoveryIsDropped(t *testing.T, drop func(region []byte) ([]byte, error)) {
	t.Helper()
	prev := dropRecoveryFromCopy
	dropRecoveryFromCopy = drop
	t.Cleanup(func() { dropRecoveryFromCopy = prev })
}

func asCryptsetupDropsIt(t *testing.T, volumeKey []byte) func(region []byte) ([]byte, error) {
	return func(region []byte) ([]byte, error) {
		h := luks2test.Load(t, append([]byte(nil), region...), volumeKey)
		delete(h.Obj("tokens"), "0")
		delete(h.Obj("keyslots"), luks2.RecoverySlot)
		h.Obj("digests", "0")["keyslots"] = []any{luks2.LaunchSlot}
		area := h.Region[2*luks2.HeaderSize+luks2test.AreaSize:][:luks2test.AreaSize]
		copy(area, luks2test.Random(t, len(area)))
		h.Write(t)
		return h.Region, nil
	}
}

// opensFor is whether the owner of priv finds the slot's secret in the record,
// and whether it gives the volume key.
func opensFor(t *testing.T, device string, priv, volumeKey []byte) bool {
	t.Helper()
	hdr, err := readCheckedHeader(device)
	if err != nil {
		t.Fatalf("the header on the device does not pass the check: %v", err)
	}
	secret, ok := secretFor(t, hdr, priv)
	if !ok {
		return false
	}
	got, err := luks2.Unwrap(hdr, luks2.RecoverySlot, secret)
	return err == nil && bytes.Equal(got, volumeKey)
}

// The slot made again opens for the owners given and no longer for one who is
// not among them, and the secret that opened it before opens nothing.
func TestTheRecoverySlotIsMadeAgainForNewOwners(t *testing.T) {
	h, key := adoptedHost(t, asCryptsetupWould(t))
	theRecoveryIsDropped(t, asCryptsetupDropsIt(t, h.formatted.VolumeKey))
	leaves, leavesPub := anOwner(t, 7)
	stays, staysPub := anOwner(t, 8)
	joins, joinsPub := anOwner(t, 9)
	if err := makeOwnerRecovery(h.device, []string{leavesPub, staysPub}, key, true); err != nil {
		t.Fatalf("a volume with no slot was not given one: %v", err)
	}
	hdr, err := readCheckedHeader(h.device)
	if err != nil {
		t.Fatal(err)
	}
	old, ok := secretFor(t, hdr, leaves)
	if !ok || !opensFor(t, h.device, stays, h.formatted.VolumeKey) {
		t.Fatal("the slot does not open for the owners it was made for")
	}

	if err := makeOwnerRecovery(h.device, []string{staysPub, joinsPub}, key, true); err != nil {
		t.Fatal(err)
	}
	if opensFor(t, h.device, leaves, h.formatted.VolumeKey) {
		t.Error("the slot made again opens for an owner who left")
	}
	for name, priv := range map[string][]byte{"stayed": stays, "joined": joins} {
		if !opensFor(t, h.device, priv, h.formatted.VolumeKey) {
			t.Errorf("the slot made again does not open for the owner who %s", name)
		}
	}
	if hdr, err = readCheckedHeader(h.device); err != nil {
		t.Fatal(err)
	}
	if _, err := luks2.Unwrap(hdr, luks2.RecoverySlot, old); err == nil {
		t.Error("the secret of the slot before opens the slot made again")
	}
	if got, err := luks2.Unwrap(hdr, luks2.LaunchSlot, key); err != nil || !bytes.Equal(got, h.formatted.VolumeKey) {
		t.Errorf("the launch no longer opens the volume: %v", err)
	}
}

// Whatever goes wrong on the way, the device keeps the slot it had.
func TestARecoverySlotThatCannotBeMadeAgainLeavesTheOneThereIs(t *testing.T) {
	for _, c := range []struct {
		name string
		drop func(t *testing.T, h *host) func([]byte) ([]byte, error)
		add  func(t *testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error)
		key  byte
	}{
		{name: "the slot cannot be taken out", drop: func(*testing.T, *host) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { return nil, errors.New("cryptsetup: exit status 1") }
		}},
		{name: "the slot is still there", drop: func(*testing.T, *host) func([]byte) ([]byte, error) {
			return func(region []byte) ([]byte, error) { return region, nil }
		}},
		{name: "what comes back is not a header", drop: func(*testing.T, *host) func([]byte) ([]byte, error) {
			return func(region []byte) ([]byte, error) { return make([]byte, len(region)), nil }
		}},
		{name: "the new slot cannot be added", add: func(*testing.T) func(region, volumeKey, secret, record []byte) ([]byte, error) {
			return func(_, _, _, _ []byte) ([]byte, error) { return nil, errors.New("cryptsetup: exit status 1") }
		}},
		{name: "another launch asks", key: 0xB2},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, key := adoptedHost(t, asCryptsetupWould(t))
			drop := asCryptsetupDropsIt(t, h.formatted.VolumeKey)
			if c.drop != nil {
				drop = c.drop(t, h)
			}
			theRecoveryIsDropped(t, drop)
			priv, pub := anOwner(t, 7)
			if err := makeOwnerRecovery(h.device, []string{pub}, key, false); err != nil {
				t.Fatal(err)
			}
			before := h.contents(t)
			if c.add != nil {
				addRecoveryToCopy = c.add(t)
			}
			if c.key != 0 {
				key = bytes.Repeat([]byte{c.key}, 32)
			}
			_, next := anOwner(t, 8)
			if err := makeOwnerRecovery(h.device, []string{next}, key, true); err == nil {
				t.Fatal("it was said to be made again")
			}
			if !bytes.Equal(before, h.contents(t)) {
				t.Fatal("the device was changed")
			}
			if !opensFor(t, h.device, priv, h.formatted.VolumeKey) {
				t.Fatal("the owner there was no longer opens the volume")
			}
		})
	}
}

// theMostOwners is as many owners' keys as a slot has room for.
func theMostOwners(t *testing.T) (first, last []byte, pubs []string) {
	t.Helper()
	for i := range MostOwnerKeys {
		priv, pub := anOwner(t, byte(10+i))
		if first == nil {
			first = priv
		}
		last, pubs = priv, append(pubs, pub)
	}
	return first, last, pubs
}

// The record has room for MostOwnerKeys owners, whose bytes are given too.
func TestARecoverySlotHasRoomForTheMostOwners(t *testing.T) {
	h, key := adoptedHost(t, asCryptsetupWould(t))
	first, last, pubs := theMostOwners(t)
	if err := makeOwnerRecovery(h.device, pubs, key, true); err != nil {
		t.Fatal(err)
	}
	if !opensFor(t, h.device, first, h.formatted.VolumeKey) || !opensFor(t, h.device, last, h.formatted.VolumeKey) {
		t.Fatal("an owner among the most there is room for cannot open the slot")
	}
}

// The same with the real cryptsetup.
func TestTheRecoverySlotIsMadeAgainOnARealVolume(t *testing.T) {
	realCryptsetup(t)
	memoryDir(t)
	device := filepath.Join(t.TempDir(), "volume.img")
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(device, 64<<20); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x5A}, 32)
	if err := formatVolume(device, key); err != nil {
		t.Fatal(err)
	}
	hdr, err := readCheckedHeader(device)
	if err != nil {
		t.Fatal(err)
	}
	volumeKey, err := luks2.Unwrap(hdr, luks2.LaunchSlot, key)
	if err != nil {
		t.Fatal(err)
	}
	leaves, leavesPub := anOwner(t, 7)
	joins, joinsPub := anOwner(t, 8)
	if err := makeOwnerRecovery(device, []string{leavesPub}, key, false); err != nil {
		t.Fatal(err)
	}
	if hdr, err = readCheckedHeader(device); err != nil {
		t.Fatal(err)
	}
	old := recoverSecret(t, hdr, leaves)

	// Twice: the slot made again can itself be made again.
	for range 2 {
		if err := makeOwnerRecovery(device, []string{joinsPub}, key, true); err != nil {
			t.Fatal(err)
		}
	}
	if opensFor(t, device, leaves, volumeKey) || !opensFor(t, device, joins, volumeKey) {
		t.Fatal("the slot made again does not open for the new owner alone")
	}
	if hdr, err = readCheckedHeader(device); err != nil {
		t.Fatal(err)
	}
	_, _, most := theMostOwners(t)
	defer func() {
		if err := makeOwnerRecovery(device, most, key, true); err != nil {
			t.Errorf("cryptsetup has no room for %d owners: %v", len(most), err)
		}
	}()
	// cryptsetup agrees, in any slot.
	for _, c := range []struct {
		name   string
		secret []byte
		opens  bool
	}{{"the new owner's secret", recoverSecret(t, hdr, joins), true}, {"the secret from before", old, false}, {"the launch's key", key, true}} {
		cmd := exec.Command("cryptsetup", "open", "--test-passphrase", "--key-file", "-", device)
		cmd.Stdin = bytes.NewReader(c.secret)
		if out, err := cmd.CombinedOutput(); (err == nil) != c.opens {
			t.Errorf("%s: opens=%v, want %v (%s)", c.name, err == nil, c.opens, out)
		}
	}
}
