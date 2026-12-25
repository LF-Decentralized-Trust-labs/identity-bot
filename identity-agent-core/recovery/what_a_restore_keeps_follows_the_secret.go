package recovery

import (
	"path/filepath"

	"identity-agent-core/keysetfiles"
)

// The copy of the key the messaging keys are under, which a restore keeps so that
// it can be abandoned, follows a change of the identity secret. Otherwise it would
// not open once it is put back.
func init() {
	keysetfiles.RegisterACopyOfTheDeviceKey(filepath.Join((&Service{}).sessionsDir(), "*.before", "files", keysetfiles.DeviceKeyFile))
}
