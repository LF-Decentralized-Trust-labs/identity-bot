//go:build !devsealedvolume

package secureenclave

import "fmt"

// A build without the devsealedvolume tag, which every production build is,
// has no development volume key (snp_development_key.go).

// DevelopmentKeyBuilt reports whether this build can derive the development
// volume key.
const DevelopmentKeyBuilt = false

var errNoDevelopmentKey = fmt.Errorf("this build has no development volume key")

// DeriveDevelopmentKey refuses: this build has no development key.
func DeriveDevelopmentKey(string) ([]byte, error) { return nil, errNoDevelopmentKey }

// DeriveEarlierDevelopmentVolumeKey refuses: this build has no development key.
func DeriveEarlierDevelopmentVolumeKey() ([]byte, error) { return nil, errNoDevelopmentKey }
