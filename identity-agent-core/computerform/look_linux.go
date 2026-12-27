//go:build linux && !android

package computerform

import "os"

func look() string {
	stated, err := os.ReadFile("/sys/class/dmi/id/chassis_type")
	if err != nil {
		return ""
	}
	return ofChassis(string(stated))
}
