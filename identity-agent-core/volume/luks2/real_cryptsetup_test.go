package luks2_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	. "identity-agent-core/volume/luks2"
	"identity-agent-core/volume/luks2/luks2test"
)

// Against cryptsetup itself, on a regular file: the shape FormatArgs and
// AddKeyArgs produce is the shape Check accepts, Unwrap recovers the volume
// key cryptsetup reports, and a header whose keyslot area is not encrypted is
// refused. Nothing here needs root: no device is activated.
//
// Runs on Linux where cryptsetup is installed; CRYPTSETUP names another
// binary to test against.

func cryptsetupForTest(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("cryptsetup's LUKS2 handling is tested on Linux")
	}
	if p := os.Getenv("CRYPTSETUP"); p != "" {
		return p
	}
	p, err := exec.LookPath("cryptsetup")
	if err != nil {
		t.Skip("cryptsetup is not installed here")
	}
	return p
}

func runCryptsetup(t *testing.T, bin string, stdin []byte, extra [][]byte, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	for _, data := range extra {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		go func(w *os.File, data []byte) { w.Write(data); w.Close() }(w, data)
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
		defer r.Close()
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cryptsetup %s: %v\n%s", args[0], err, out)
	}
}

func TestThisSoftwaresFormatAgainstRealCryptsetup(t *testing.T) {
	bin := cryptsetupForTest(t)
	dir := t.TempDir()
	device := filepath.Join(dir, "volume.img")
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(device, 64<<20); err != nil {
		t.Fatal(err)
	}
	launchKey := random(t, 32)
	runCryptsetup(t, bin, launchKey, nil, FormatArgs(device)...)

	f, err := os.Open(device)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h, err := Read(f, 64<<20)
	if err != nil {
		t.Fatalf("the header cryptsetup formatted was refused: %v", err)
	}
	key, err := Unwrap(h, LaunchSlot, launchKey)
	if err != nil {
		t.Fatal(err)
	}
	vkFile := filepath.Join(dir, "vk")
	runCryptsetup(t, bin, launchKey, nil, "luksDump", "--dump-volume-key", "--volume-key-file", vkFile,
		"--batch-mode", "--key-file", "-", device)
	want, err := os.ReadFile(vkFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, want) {
		t.Fatal("the launch slot unwrapped to a key other than the one cryptsetup reports")
	}

	// The recovery slot and its record, added to a copy of the checked header.
	headerFile := filepath.Join(dir, "header")
	if err := os.WriteFile(headerFile, h.Region, 0o600); err != nil {
		t.Fatal(err)
	}
	secret := random(t, 32)
	runCryptsetup(t, bin, nil, [][]byte{key, secret}, AddKeyArgs(headerFile, "/dev/fd/3", "/dev/fd/4")...)
	token := map[string]any{"type": RecoveryTokenType, "keyslots": []string{RecoverySlot}}
	var owners []map[string]string
	for range luks2test.PadTo {
		owners = append(owners, map[string]string{"epk_b64": b64(random(t, 32)), "wrapped_b64": b64(random(t, 48)), "nonce_b64": b64(random(t, 12)), "owner_bytes_b64": b64(random(t, 32))})
	}
	token["owners"] = owners
	tokenJSON, _ := json.Marshal(token)
	runCryptsetup(t, bin, tokenJSON, nil, "token", "import", "--token-id", "0", headerFile)

	region, err := os.ReadFile(headerFile)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := Check(region)
	if err != nil {
		t.Fatalf("the header with the recovery slot was refused: %v", err)
	}
	for _, c := range []struct {
		slot string
		k    []byte
	}{{LaunchSlot, launchKey}, {RecoverySlot, secret}} {
		got, err := Unwrap(h2, c.slot, c.k)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("slot %s after adding the recovery slot: %v", c.slot, err)
		}
	}

	// A header whose launch keyslot area is not encrypted, around a key of the
	// test's choosing, is refused.
	chosen := random(t, VolumeKeySize)
	unencrypted := luks2test.WithAnUnencryptedKeyslot(t, h.Region, chosen)
	if _, err := Check(unencrypted); err == nil {
		t.Fatal("a header whose keyslot area is not encrypted was accepted")
	}
}
