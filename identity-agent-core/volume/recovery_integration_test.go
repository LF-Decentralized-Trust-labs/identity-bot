package volume

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/volume/luks2"
)

// Against real cryptsetup.
//
// The owners' recovery slot is added through the same calls a sealed machine
// makes: the volume formatted with this software's parameters, its header
// read and checked, the slot and record added to a copy in memory by
// cryptsetup, the copy checked again and written back. Nothing here activates
// a device, so it needs no root, only Linux with cryptsetup installed.
//
// Opening the volume needs root and a loop device, so that test runs only
// when asked:
//
//	sudo SNP_LUKS_INTEGRATION=1 go test -run AgainstARealVolume ./volume

func realCryptsetup(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("cryptsetup runs on Linux")
	}
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Skip("cryptsetup is not installed here")
	}
}

// memoryDir points headerCopyDir at a directory in memory for the test.
func memoryDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if isMemoryBacked(dir) != nil {
		shm, err := os.MkdirTemp("/dev/shm", "volume-test-")
		if err != nil || isMemoryBacked(shm) != nil {
			t.Skip("no memory-backed directory to hold a header copy")
		}
		t.Cleanup(func() { os.RemoveAll(shm) })
		dir = shm
	}
	prev := headerCopyDir
	headerCopyDir = dir
	t.Cleanup(func() { headerCopyDir = prev })
}

func TestOwnerRecoveryAgainstARealVolume(t *testing.T) {
	realCryptsetup(t)
	memoryDir(t)

	device := filepath.Join(t.TempDir(), "volume.img")
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(device, 64<<20); err != nil {
		t.Fatal(err)
	}

	// The key an instance would have derived from its launch.
	instanceKey := make([]byte, 32)
	for i := range instanceKey {
		instanceKey[i] = byte(i + 1)
	}
	if err := formatVolume(device, instanceKey); err != nil {
		t.Fatalf("could not create the volume: %v", err)
	}
	hdr, err := readCheckedHeader(device)
	if err != nil {
		t.Fatalf("the volume cryptsetup formatted was refused: %v", err)
	}
	volumeKey, err := luks2.Unwrap(hdr, luks2.LaunchSlot, instanceKey)
	if err != nil {
		t.Fatal(err)
	}

	// The owner, holding a seed this machine never sees.
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i * 3)
	}
	ownerPriv, ownerPub, err := backup.DeriveSealKeypair(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(ownerPub)
	if err := addOwnerRecoveryFor(device, []string{pub}, instanceKey); err != nil {
		t.Fatalf("could not add the recovery slot: %v", err)
	}

	// It records itself, so a second attempt does not add another.
	present, err := hasOwnerRecovery(device)
	if err != nil || !present {
		t.Fatalf("the recovery record was not found afterwards (%v, %v)", present, err)
	}
	before, _ := os.ReadFile(device)
	if err := addOwnerRecoveryFor(device, []string{pub}, instanceKey); err != nil {
		t.Fatalf("a second attempt was not a no-op: %v", err)
	}
	if after, _ := os.ReadFile(device); !bytes.Equal(before, after) {
		t.Fatal("a second attempt changed the volume")
	}

	// THE POINT: the owner recovers the secret from the header and it gives
	// the volume key, using nothing this machine holds.
	hdr, err = readCheckedHeader(device)
	if err != nil {
		t.Fatal(err)
	}
	secret := recoverSecret(t, hdr, ownerPriv)
	got, err := luks2.Unwrap(hdr, luks2.RecoverySlot, secret)
	if err != nil || !bytes.Equal(got, volumeKey) {
		t.Fatalf("the recovered secret did not give the volume key, so an owner could not "+
			"get their data back after a firmware update: %v", err)
	}

	// cryptsetup itself agrees: the recovered secret opens the slot.
	cmd := exec.Command("cryptsetup", "open", "--test-passphrase", "--key-slot", luks2.RecoverySlot,
		"--key-file", "-", device)
	cmd.Stdin = bytes.NewReader(secret)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cryptsetup does not open the recovery slot with the owner's secret: %v %s", err, out)
	}
}

func recoverSecret(t *testing.T, hdr *luks2.Header, ownerPriv []byte) []byte {
	t.Helper()
	secret, ok := secretFor(t, hdr, ownerPriv)
	if !ok {
		t.Fatal("the owner could not recover a secret from the volume's own header")
	}
	return secret
}

// secretFor is the recovery slot's secret as the owner of ownerPriv finds it
// in the volume's record, and whether they do.
func secretFor(t *testing.T, hdr *luks2.Header, ownerPriv []byte) ([]byte, bool) {
	t.Helper()
	var meta struct {
		Tokens map[string]ownerRecoverySlot `json:"tokens"`
	}
	text := hdr.Region[4096:luks2.HeaderSize]
	if i := bytes.IndexByte(text, 0); i >= 0 {
		text = text[:i]
	}
	if err := json.Unmarshal(text, &meta); err != nil {
		t.Fatal(err)
	}
	for _, o := range meta.Tokens["0"].Owners {
		epk, _ := base64.StdEncoding.DecodeString(o.EphemeralPublicKeyB64)
		wrapped, _ := base64.StdEncoding.DecodeString(o.WrappedSecretB64)
		nonce, _ := base64.StdEncoding.DecodeString(o.NonceB64)
		if s, err := backup.UnsealBEK(ownerPriv, epk, wrapped, nonce); err == nil {
			return s, true
		}
	}
	return nil, false
}

// A sealed volume opened for real: formatted on a blank loop device, checked,
// opened from the checked copy with the unwrapped key, the mapping checked,
// and opened again on the next boot.
func TestASealedVolumeOpensAgainstARealVolume(t *testing.T) {
	realCryptsetup(t)
	if os.Getenv("SNP_LUKS_INTEGRATION") != "1" {
		t.Skip("set SNP_LUKS_INTEGRATION=1 and run as root to open a real volume")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to attach a loop device and open a mapping")
	}
	memoryDir(t)

	backing := filepath.Join(t.TempDir(), "volume.img")
	if err := os.WriteFile(backing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(backing, 64<<20); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("losetup", "--find", "--show", backing).Output()
	if err != nil {
		t.Fatalf("could not attach a loop device: %v", err)
	}
	device := string(bytes.TrimSpace(out))
	defer exec.Command("losetup", "-d", device).Run()

	name := "seal-test-" + filepath.Base(filepath.Dir(backing))
	var records []opened
	prev := recordOpened
	recordOpened = func(o opened) error { records = append(records, o); return nil }
	defer func() { recordOpened = prev }()
	launch(t, 0xA1)

	for boot := 1; boot <= 2; boot++ {
		if err := seal([]string{device, name}); err != nil {
			t.Fatalf("boot %d: %v", boot, err)
		}
		if _, err := os.Stat("/dev/mapper/" + name); err != nil {
			t.Fatalf("boot %d: no mapping: %v", boot, err)
		}
		if err := exec.Command("cryptsetup", "close", name).Run(); err != nil {
			t.Fatalf("boot %d: could not close the mapping: %v", boot, err)
		}
	}
	if len(records) != 2 {
		t.Fatalf("recorded %d openings, want 2", len(records))
	}
}
