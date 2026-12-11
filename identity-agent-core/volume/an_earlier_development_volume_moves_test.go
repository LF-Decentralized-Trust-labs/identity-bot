//go:build devsealedvolume && linux

package volume

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/volume/luks2"
)

// A development volume made before this release moves to the development key,
// with real cryptsetup on a file, keeping its volume key and every byte of its
// data, and a stop at any point is finished by the next attempt.
//
// The earlier volume is made exactly as the earlier release made one: its
// luksFormat options, its key, and for an adopted machine its owners' recovery
// slot (luksAddKey with the same options, and the token). Needs cryptsetup and
// a memory-backed /dev/shm; skipped without them.

func needCryptsetup(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Skip("no cryptsetup")
	}
	dir, err := os.MkdirTemp("/dev/shm", "moved-")
	if err != nil {
		t.Skip("no /dev/shm")
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	prev := headerCopyDir
	headerCopyDir = dir
	t.Cleanup(func() { headerCopyDir = prev })
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func cs(t *testing.T, keys [][]byte, args ...string) string {
	t.Helper()
	out, err := earlierRun(keys, args...)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// earlierVolume makes a volume as the earlier release did, with data after
// the header, and returns its path and the hash of its data area.
type made struct {
	adopted    bool
	unlabelled bool
	sector     string
}

func earlierVolume(t *testing.T, earlier []byte, adopted bool) (string, string) {
	return earlierVolumeMade(t, earlier, made{adopted: adopted})
}

func earlierVolumeMade(t *testing.T, earlier []byte, m made) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 64<<20); err != nil {
		t.Fatal(err)
	}
	// The earlier release's luksFormat (seal.go before this release), with
	// 512-byte sectors as a virtio disk gives it.
	cs(t, [][]byte{earlier}, "luksFormat", "--type", "luks2", "--pbkdf", "argon2id", "--pbkdf-memory", "32768",
		"--sector-size", map[bool]string{true: m.sector, false: "512"}[m.sector != ""], "--batch-mode", "--key-file", "/dev/fd/3", path)
	if m.adopted {
		cs(t, [][]byte{earlier, randomKey(t)}, "luksAddKey", "--batch-mode", "--pbkdf", "argon2id",
			"--pbkdf-memory", "32768", "--key-slot", "1", "--key-file", "/dev/fd/3", path, "/dev/fd/4")
		tok := `{"type":"identity-agent-owner-recovery-v2","keyslots":["1"],"owners":[]}`
		cmd := exec.Command("cryptsetup", "token", "import", path)
		cmd.Stdin = strings.NewReader(tok)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("token import: %v %s", err, out)
		}
	}
	if !m.unlabelled {
		labelLikeTheHost(t, path)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4<<20)
	rand.Read(data)
	if _, err := f.WriteAt(data, luks2.DataOffset); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return path, dataHash(t, path)
}

func dataHash(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b[luks2.DataOffset:])
	return hex.EncodeToString(h[:])
}

func volumeKeyOf(t *testing.T, path string, key []byte) string {
	t.Helper()
	out := cs(t, [][]byte{key}, "luksDump", "--dump-volume-key", "--batch-mode", "--key-file", "/dev/fd/3", path)
	var hexKey strings.Builder
	in := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "MK dump:") || strings.HasPrefix(line, "Volume key:") {
			in = true
			line = line[strings.Index(line, ":")+1:]
		} else if in && !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			in = false
		}
		if in {
			hexKey.WriteString(strings.ReplaceAll(strings.TrimSpace(line), " ", ""))
		}
	}
	if hexKey.Len() != 128 {
		t.Fatalf("could not read the volume key from luksDump:\n%s", out)
	}
	return hexKey.String()
}

// labelLikeTheHost writes the label as a development host does before a
// move: into both binary header copies, checksums redone, sequence numbers
// unchanged.
func labelLikeTheHost(t *testing.T, path string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	region := make([]byte, 2*luks2.HeaderSize)
	if _, err := f.ReadAt(region, 0); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		h := region[i*luks2.HeaderSize : (i+1)*luks2.HeaderSize]
		clear(h[24:72])
		copy(h[24:], luks2.DevelopmentLabel)
		clear(h[448:512])
		sum := sha256.Sum256(h)
		copy(h[448:], sum[:])
	}
	if _, err := f.WriteAt(region, 0); err != nil {
		t.Fatal(err)
	}
}

// opensWith reports whether any keyslot opens with key, as cryptsetup reads
// the header, changing nothing.
func opensWith(path string, key []byte) bool {
	_, err := earlierRun([][]byte{key}, "open", "--test-passphrase", "--disable-locks", "--key-file", "/dev/fd/3", path)
	return err == nil
}

func withEarlierKey(t *testing.T, k []byte) {
	t.Helper()
	prev := earlierKey
	earlierKey = func() ([]byte, error) { return append([]byte(nil), k...), nil }
	t.Cleanup(func() { earlierKey = prev })
}

// The end state: the shape a new development volume has, the same volume key
// under the development key in the launch slot, no recovery slot, the earlier
// key opening nothing, and the data untouched.
func checkMoved(t *testing.T, path string, earlier, dev []byte, vk, data string) {
	t.Helper()
	hdr, err := readCheckedHeader(path)
	if err != nil {
		t.Fatalf("the moved header is refused: %v", err)
	}
	got, err := luks2.Unwrap(hdr, luks2.LaunchSlot, dev)
	if err != nil {
		t.Fatalf("the launch slot does not open with the development key: %v", err)
	}
	if hex.EncodeToString(got) != vk {
		t.Fatal("the moved volume has another volume key, so its data is lost")
	}
	if hdr.HasRecovery() {
		t.Fatal("the moved header carries a recovery slot it has no secret for")
	}
	if opensWith(path, earlier) {
		t.Fatal("the earlier key still opens the moved volume")
	}
	if dataHash(t, path) != data {
		t.Fatal("the data area changed")
	}
	region, _ := readHeaderRegion(path)
	launchTo := 2*luks2.HeaderSize + luks2.AreaSize
	rest := region[launchTo:]
	if !bytes.Equal(rest, make([]byte, len(rest))) {
		t.Fatal("the earlier keyslots' material is still in the keyslot area")
	}
}

func TestAnEarlierDevelopmentVolumeMovesToTheDevelopmentKey(t *testing.T) {
	needCryptsetup(t)
	for _, adopted := range []bool{false, true} {
		earlier, dev := randomKey(t), randomKey(t)
		withEarlierKey(t, earlier)
		path, data := earlierVolume(t, earlier, adopted)
		if _, err := readCheckedHeader(path); err == nil {
			t.Fatal("the earlier volume passed the header check, so this test proves nothing")
		}
		vk := volumeKeyOf(t, path, earlier)

		moved, err := moveEarlierVolume(path, dev)
		if err != nil || !moved {
			t.Fatalf("adopted %v: moved %v, %v", adopted, moved, err)
		}
		checkMoved(t, path, earlier, dev, vk, data)
	}
}

// Stopped after each write, the volume still opens with the development key,
// and the next boot (the header read, then the move) finishes it.
func TestAMoveStoppedAtAnyPointIsFinishedByTheNext(t *testing.T) {
	needCryptsetup(t)
	for stop := 0; ; stop++ {
		earlier, dev := randomKey(t), randomKey(t)
		withEarlierKey(t, earlier)
		path, data := earlierVolume(t, earlier, true)
		vk := volumeKeyOf(t, path, earlier)

		stopMoveAfter = stop
		moved, err := moveEarlierVolume(path, dev)
		stopMoveAfter = -1
		if err == nil && moved {
			if stop < 4 {
				t.Fatalf("the move made only %d writes", stop)
			}
			return
		}
		if !errors.Is(err, errMoveStopped) {
			t.Fatalf("stop %d: moved %v, %v", stop, moved, err)
		}
		if !opensWith(path, dev) {
			t.Fatalf("stopped after %d writes, the volume does not open with the development key", stop)
		}
		if got := volumeKeyOf(t, path, dev); got != vk {
			t.Fatalf("stopped after %d writes, the development key opens another volume key", stop)
		}
		// The next boot: the header read, the clearing of what an earlier
		// header left, and if the header still does not pass, the move.
		if hdr, err := readCheckedHeader(path); err == nil {
			if err := clearMoveLeftovers(path, hdr); err != nil {
				t.Fatal(err)
			}
			checkMoved(t, path, earlier, dev, vk, data)
			continue
		}
		if moved, err = moveEarlierVolume(path, dev); err != nil || !moved {
			t.Fatalf("stop %d: the next attempt: moved %v, %v", stop, moved, err)
		}
		checkMoved(t, path, earlier, dev, vk, data)
	}
}

// A primary header torn while it was written: the next boot's header read
// takes the secondary, already the new header, and rewrites the primary.
func TestATornPrimaryIsSettledByTheNextHeaderRead(t *testing.T) {
	needCryptsetup(t)
	earlier, dev := randomKey(t), randomKey(t)
	withEarlierKey(t, earlier)
	path, data := earlierVolume(t, earlier, true)
	vk := volumeKeyOf(t, path, earlier)
	if moved, err := moveEarlierVolume(path, dev); err != nil || !moved {
		t.Fatal(moved, err)
	}
	f, _ := os.OpenFile(path, os.O_RDWR, 0)
	f.WriteAt([]byte{0xFF, 0xFF}, 1000)
	f.Close()
	checkMoved(t, path, earlier, dev, vk, data)
}

// Refused before anything is written: a volume without a development
// host's label, and one whose data is not where or not encrypted how the
// new header would put it.
func TestAVolumeThatCannotBeMovedIsRefusedUnwritten(t *testing.T) {
	needCryptsetup(t)
	for _, c := range []struct {
		name string
		m    made
	}{
		{"unlabelled, as a production machine's", made{adopted: true, unlabelled: true}},
		{"4096-byte sectors", made{adopted: true, sector: "4096"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			earlier, dev := randomKey(t), randomKey(t)
			withEarlierKey(t, earlier)
			path, _ := earlierVolumeMade(t, earlier, c.m)
			before, _ := os.ReadFile(path)
			moved, err := moveEarlierVolume(path, dev)
			if moved || err == nil {
				t.Fatalf("moved %v, %v", moved, err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("a volume that is refused was written to")
			}
			if !opensWith(path, earlier) {
				t.Fatal("the refused volume no longer opens with the earlier key")
			}
		})
	}
}

// A volume the earlier key does not open is not this machine's earlier
// volume: nothing is written.
func TestAVolumeTheEarlierKeyDoesNotOpenIsLeftAlone(t *testing.T) {
	needCryptsetup(t)
	earlier, dev := randomKey(t), randomKey(t)
	withEarlierKey(t, randomKey(t))
	path, _ := earlierVolume(t, earlier, true)
	before, _ := os.ReadFile(path)
	moved, err := moveEarlierVolume(path, dev)
	if moved || err != nil {
		t.Fatalf("moved %v, %v", moved, err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("a volume that is not this machine's was written to")
	}
}

// A production machine's volume made by the earlier release is formatted
// exactly as a development one (the same luksFormat, the same earlier key), so
// one labelled by mistake, by hand, is moved like any other. Nothing is lost:
// it opens with the development key, with the same volume key and data.
func TestAProductionVolumeMovedByMistakeStillOpens(t *testing.T) {
	needCryptsetup(t)
	earlier, dev := randomKey(t), randomKey(t)
	withEarlierKey(t, earlier)
	path, data := earlierVolumeMade(t, earlier, made{adopted: true, unlabelled: true})
	vk := volumeKeyOf(t, path, earlier)
	cs(t, nil, "config", "--label", luks2.DevelopmentLabel, path)
	if moved, err := moveEarlierVolume(path, dev); err != nil || !moved {
		t.Fatalf("moved %v, %v", moved, err)
	}
	checkMoved(t, path, earlier, dev, vk, data)
}
