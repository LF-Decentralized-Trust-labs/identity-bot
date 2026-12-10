//go:build !devsealedvolume

package volume

import (
	"identity-agent-core/secureenclave"
	"identity-agent-core/volume/luks2"
)

// launchKey is the key this launch seals its data volume with: bound to the
// software's measurement and its launch policy (secureenclave.DeriveKey). A
// test in this package stands a different launch in its place.
var launchKey = func() ([]byte, error) { return secureenclave.DeriveKey(volumeKeyPurpose) }

// moveEarlierVolume moves nothing: only a development build moves a volume
// made before this release (launch_key_development.go).
func moveEarlierVolume(string, []byte) (bool, error) { return false, nil }

// clearMoveLeftovers has nothing to clear in a build that moves nothing.
func clearMoveLeftovers(string, *luks2.Header) error { return nil }
