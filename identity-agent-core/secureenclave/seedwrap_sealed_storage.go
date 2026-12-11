package secureenclave

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// IS THE DATA DIRECTORY ON THE ENCRYPTED VOLUME THIS BOOT OPENED?
//
// On the black box the data directory is a LUKS volume mounted at
// /var/lib/identity-agent. If it is not mounted, the directory is an ordinary
// folder on the root filesystem and everything written there is unprotected.
//
// Being on some dm-crypt mapping is not enough: the data device is supplied by
// the machine's host, and the one mapping that counts is the one the volume
// command opened this boot, from a header it checked and a key it unwrapped
// itself. That command records the mapping's device number and device-mapper
// UUID in memory (RecordSealedVolume); this check finds which mount the
// directory is on and holds the device behind it to that record.

// defaultSealedDataDir is where the sealed image mounts the volume.
const defaultSealedDataDir = "/var/lib/identity-agent"

// The files read, as vars so a test can supply its own.
var (
	mountInfoPath = "/proc/self/mountinfo"
	sysfsRoot     = "/sys"
	// sealedVolumeRecordPath is the volume command's record of the mapping it
	// opened. /run is memory inside the guest, written only by the guest.
	sealedVolumeRecordPath = "/run/identity-agent-sealed-volume"
)

// RecordSealedVolume records the mapping the volume command opened and
// checked this boot: its device number (major:minor) and its device-mapper
// UUID.
func RecordSealedVolume(mapping, dmUUID string) error {
	if _, err := parseMajorMinor(mapping); err != nil || !strings.HasPrefix(dmUUID, "CRYPT-LUKS2-") ||
		strings.ContainsAny(dmUUID+mapping, " \n") {
		return fmt.Errorf("not a mapping to record: %q %q", mapping, dmUUID)
	}
	return os.WriteFile(sealedVolumeRecordPath, []byte(mapping+" "+dmUUID+"\n"), 0o644)
}

// sealedVolumeRecord reads RecordSealedVolume's record.
func sealedVolumeRecord() (mapping, dmUUID string, err error) {
	b, err := os.ReadFile(sealedVolumeRecordPath)
	if err != nil {
		return "", "", fmt.Errorf("no sealed volume was opened and checked this boot: %w", err)
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return "", "", fmt.Errorf("the record of the sealed volume opened this boot is not readable")
	}
	return f[0], f[1], nil
}

// agentDataDir is the directory the agent keeps its state in.
func agentDataDir() string {
	if d := os.Getenv("AGENT_DATA_DIR"); d != "" {
		return d
	}
	return defaultSealedDataDir
}

// dataDirIsOnADmCryptVolume returns nil when dir sits on the dm-crypt mapping
// the volume command opened and checked this boot, and otherwise says what it
// is on instead.
func dataDirIsOnADmCryptVolume(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return fmt.Errorf("cannot read the mount table: %w", err)
	}
	defer f.Close()

	var bestMount, bestDev string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		// id parent major:minor root mountpoint opts [optional...] - fstype source superopts
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountField(fields[4])
		if !pathIsUnder(abs, mp) {
			continue
		}
		// The most specific mount wins; among equals the later one is on top.
		if len(mp) >= len(bestMount) {
			bestMount, bestDev = mp, fields[2]
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("cannot read the mount table: %w", err)
	}
	if bestMount == "" {
		return fmt.Errorf("%s is not on any mount", abs)
	}
	if _, err := parseMajorMinor(bestDev); err != nil {
		return fmt.Errorf("%s is on %s, whose device %q is not a block device", abs, bestMount, bestDev)
	}
	uuid, err := os.ReadFile(filepath.Join(sysfsRoot, "dev", "block", bestDev, "dm", "uuid"))
	if err != nil {
		return fmt.Errorf("%s is on %s (device %s), which is not a device-mapper volume", abs, bestMount, bestDev)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(uuid)), "CRYPT-") {
		return fmt.Errorf("%s is on %s (device %s), which is not an encrypted volume", abs, bestMount, bestDev)
	}
	mapping, dmUUID, err := sealedVolumeRecord()
	if err != nil {
		return err
	}
	if bestDev != mapping || strings.TrimSpace(string(uuid)) != dmUUID {
		return fmt.Errorf("%s is on %s (device %s), which is not the volume opened and checked this boot (device %s)",
			abs, bestMount, bestDev, mapping)
	}
	return nil
}

func pathIsUnder(path, mount string) bool {
	if mount == "/" {
		return true
	}
	return path == mount || strings.HasPrefix(path, mount+"/")
}

func parseMajorMinor(s string) ([2]int, error) {
	maj, min, ok := strings.Cut(s, ":")
	if !ok {
		return [2]int{}, fmt.Errorf("not major:minor")
	}
	a, err1 := strconv.Atoi(maj)
	b, err2 := strconv.Atoi(min)
	if err1 != nil || err2 != nil {
		return [2]int{}, fmt.Errorf("not major:minor")
	}
	return [2]int{a, b}, nil
}

// unescapeMountField undoes the kernel's octal escapes (a space is \040).
func unescapeMountField(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
