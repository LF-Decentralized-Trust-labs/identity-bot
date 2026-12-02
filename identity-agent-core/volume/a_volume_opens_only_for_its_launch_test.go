package volume

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A sealed volume opens for the launch that sealed it and for no other, and a
// launch that cannot open it says so truthfully and tries nothing else.
//
// seal runs for real here. Two things stand in: the launch's key (launchKey),
// since no test machine has the processor that derives it, and cryptsetup,
// since formatting a real device needs root. The stand-in cryptsetup keeps the
// key a "volume" was formatted with beside it and opens it only with that key,
// failing with cryptsetup's own exit status for a wrong passphrase. The real
// cryptsetup is exercised by TestOwnerRecoveryAgainstARealVolume.

const standInCryptsetup = `#!/bin/sh
# A stand-in for cryptsetup: a "volume" is a file holding a marker and the key it
# was formatted with; a recovery record, if any, sits beside it.
cmd="$1"; shift
last=""; prev=""
for a in "$@"; do prev="$last"; last="$a"; done
case "$cmd" in
isLuks)
  head -c 8 "$last" 2>/dev/null | grep -q FAKELUKS && exit 0
  exit 1 ;;
luksFormat)
  { printf FAKELUKS; od -An -tx1 | tr -d ' \n'; } > "$last" ;;
open)
  key=$(od -An -tx1 | tr -d ' \n')
  have=$(tail -c +9 "$prev")
  [ "$key" = "$have" ] && exit 0
  echo "No key available with this passphrase." >&2
  exit 2 ;;
luksDump)
  if [ -f "$last.token" ]; then cat "$last.token"; else echo '{"tokens":{}}'; fi ;;
*)
  echo "stand-in cryptsetup: $cmd not supported" >&2; exit 1 ;;
esac
`

// sealedHost puts the stand-in cryptsetup and mkfs on PATH and returns a device
// path with nothing on it yet.
func sealedHost(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in cryptsetup is a POSIX shell script")
	}
	bin := t.TempDir()
	for name, body := range map[string]string{
		"cryptsetup": standInCryptsetup,
		"mkfs.ext4":  "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	device := filepath.Join(t.TempDir(), "vdb")
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return device
}

// launch stands in for the key a launch derives, and counts how often it is
// asked.
func launch(t *testing.T, key byte) *int {
	t.Helper()
	asked := 0
	prev := launchKey
	launchKey = func() ([]byte, error) {
		asked++
		return bytes.Repeat([]byte{key}, 32), nil
	}
	t.Cleanup(func() { launchKey = prev })
	return &asked
}

func TestTheSameLaunchOpensTheVolumeItSealed(t *testing.T) {
	device := sealedHost(t)

	asked := launch(t, 0xA1)
	if err := seal([]string{device}); err != nil {
		t.Fatalf("first boot could not seal the volume: %v", err)
	}
	if err := seal([]string{device}); err != nil {
		t.Fatalf("the launch that sealed the volume could not open it on the next boot: %v", err)
	}
	if *asked != 2 {
		t.Fatalf("the launch's key was asked for %d times over two boots, want once per boot", *asked)
	}
}

// A different measurement or a different launch policy is, to this code, a
// different key from the processor. It must not open the volume, must not
// touch it, and must say why without inviting a reformat.
func TestADifferentLaunchCannotOpenTheVolume(t *testing.T) {
	device := sealedHost(t)

	launch(t, 0xA1)
	if err := seal([]string{device}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(device)
	if err != nil {
		t.Fatal(err)
	}

	asked := launch(t, 0xB2)
	err = seal([]string{device})
	if err == nil {
		t.Fatal("a different launch opened the volume")
	}
	for _, says := range []string{"derives a different key from the one this volume was sealed with", "the processor", "firmware level", "intact", "must not be reformatted", "restoring it onto a new machine from its backup"} {
		if !strings.Contains(err.Error(), says) {
			t.Errorf("the refusal does not say %q:\n%v", says, err)
		}
	}
	if strings.Contains(err.Error(), "recovery slot") {
		t.Errorf("the refusal mentions a recovery slot the volume does not carry:\n%v", err)
	}
	if *asked != 1 {
		t.Errorf("the refused boot asked for %d keys; it asks for its own once and tries nothing else", *asked)
	}
	after, err := os.ReadFile(device)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the volume was changed by a launch that could not open it")
	}

	// The launch that sealed it still opens it.
	launch(t, 0xA1)
	if err := seal([]string{device}); err != nil {
		t.Fatalf("the sealing launch could no longer open its volume: %v", err)
	}
}

// Where the owners were given a recovery slot, the refusal says the volume
// carries it, and says only that.
func TestARefusedLaunchMentionsTheOwnersRecoverySlot(t *testing.T) {
	device := sealedHost(t)

	launch(t, 0xA1)
	if err := seal([]string{device}); err != nil {
		t.Fatal(err)
	}
	token := `{"tokens":{"0":{"type":"` + recoveryTokenType + `"}}}`
	if err := os.WriteFile(device+".token", []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}

	launch(t, 0xB2)
	err := seal([]string{device})
	if err == nil {
		t.Fatal("a different launch opened the volume")
	}
	if !strings.Contains(err.Error(), "also carries its owners' recovery slot") {
		t.Errorf("the refusal does not mention the owners' recovery slot:\n%v", err)
	}
}

// A failure that is not a wrong key is not reported as one.
func TestAnOpenFailureThatIsNotTheKeyIsNotCalledADifferentLaunch(t *testing.T) {
	device := sealedHost(t)

	launch(t, 0xA1)
	if err := seal([]string{device}); err != nil {
		t.Fatal(err)
	}
	// cryptsetup's exit status for a busy device.
	busy := filepath.Join(filepath.Dir(device), "busy")
	if err := os.MkdirAll(busy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(busy, "cryptsetup"),
		[]byte("#!/bin/sh\ncase \"$1\" in isLuks) exit 0;; esac\necho busy >&2\nexit 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", busy+string(os.PathListSeparator)+os.Getenv("PATH"))

	err := seal([]string{device})
	if err == nil {
		t.Fatal("a busy device was reported as opened")
	}
	if strings.Contains(err.Error(), "derives a different key") {
		t.Errorf("a busy device was reported as a different key:\n%v", err)
	}
	if !strings.Contains(err.Error(), "must not be reformatted") {
		t.Errorf("the failure does not warn against a reformat:\n%v", err)
	}
}
