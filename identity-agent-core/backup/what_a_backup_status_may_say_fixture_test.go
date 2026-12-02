package backup

import (
	"identity-agent-core/devicekind"
	"identity-agent-core/store"
)

// aServiceOnAPersonsDevice is NewService as a person's device makes it, whose
// stored root seed makes its identity's key and is a 24-word phrase's: the
// device that writes a backup its recovery words open.
func aServiceOnAPersonsDevice(dataDir string, st store.Store) *Service {
	svc := NewService(dataDir, st)
	svc.Kind = devicekind.PersonsDevice
	svc.TheSeedMakesTheIdentitysKey = func() bool { return true }
	svc.TheSeedIsATwentyFourWordPhrases = func() bool { return true }
	return svc
}
