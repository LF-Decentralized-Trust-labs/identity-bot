package backup

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"

	"identity-agent-core/atomicfile"
)

// THE LAST COPY WITH THE MESSAGING KEYS IS KEPT.
//
// A backup goes on where this device no longer opens its messaging keys (the key
// they are sealed under is damaged, or the hardware was replaced): everything
// else must still be backed up. But such a backup lacks them, and two of them
// would push out the copies on this device that hold them. So from the first one
// that lacks them the newest copy made before it is kept beside the newest two,
// and status says so, until a new copy that holds them all stands on this device.

// keptForItsKeys names that copy, in the exports folder. The name in it is empty
// where there was no copy.
const keptForItsKeys = ".kept-for-its-messaging-keys.json"

func keptForItsMessagingKeys(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, keptForItsKeys))
	if err != nil {
		return ""
	}
	var name string
	if json.Unmarshal(raw, &name) != nil || name != "" && AcceptableExportName(name) != nil {
		return ""
	}
	return name
}

// letTheCopyThatHeldTheMessagingKeysGo is called when an archive with every
// messaging key was made. copyStands is that it is a copy on this device, and in
// its place. Until one is, a copy that is kept stays.
func (s *Service) letTheCopyThatHeldTheMessagingKeysGo(copyStands bool) {
	dir := filepath.Join(s.DataDir, "exports")
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	if !copyStands && keptForItsMessagingKeys(dir) != "" {
		return
	}
	if err := os.Remove(filepath.Join(dir, keptForItsKeys)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[backup] the copy kept for its messaging keys could not be let go: %v", err)
	}
}

// keepTheCopyThatHoldsTheMessagingKeys is called when an archive that lacks
// messaging keys was made, before any older copy is removed for it. being is the
// name of the copy it becomes, where it becomes one.
func (s *Service) keepTheCopyThatHoldsTheMessagingKeys(being string) {
	dir := filepath.Join(s.DataDir, "exports")
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	path := filepath.Join(dir, keptForItsKeys)
	if _, err := os.Stat(path); err == nil {
		return // kept already
	}
	var written []string
	if raw, err := os.ReadFile(filepath.Join(dir, exportLedger)); err == nil {
		_ = json.Unmarshal(raw, &written)
	}
	held := ""
	for _, n := range slices.Backward(written) {
		if n != being && AcceptableExportName(n) == nil && readsBackWhole(filepath.Join(dir, n)) {
			held = n
			break
		}
	}
	raw, _ := json.Marshal(held)
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = atomicfile.Write(path, raw, 0o600)
	}
	if err != nil {
		log.Printf("[backup] the copy that holds the messaging keys could not be marked to be kept: %v", err)
	}
}

func messagingKeysWarning(dataDir string) string {
	if _, err := os.Stat(filepath.Join(dataDir, "exports", keptForItsKeys)); err != nil {
		return ""
	}
	return "This device cannot open some of its private messaging keys, so new backups do not hold them. " +
		"Restore a backup made before, and keep it until then."
}
