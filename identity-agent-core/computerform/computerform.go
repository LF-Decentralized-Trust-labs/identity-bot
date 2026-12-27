// Package computerform says whether the computer this core runs on is a laptop
// or a desktop, so that a list of computers can show the right picture.
//
// It is not the kind of device the core was declared to run on (devicekind),
// which decides what may be done there. Nothing is ever decided by this.
package computerform

import (
	"strconv"
	"strings"
	"sync"
)

// The two forms. Empty is not known.
const (
	Laptop  = "laptop"
	Desktop = "desktop"
)

// Known is said where it is one of the two forms, and empty for anything else.
func Known(said string) string {
	switch said {
	case Laptop, Desktop:
		return said
	}
	return ""
}

// OfThisComputer is this computer's form, or empty where it cannot be told. A
// computer does not change it, so it is looked up once for each start of the
// core, also where that fails: whoever keeps it goes on with what it said before.
var OfThisComputer = sync.OnceValue(look)

// ofPowerSources reads what macOS's pmset prints of the power sources. A
// laptop has a battery of its own; a battery backup beside a desktop is named
// otherwise.
func ofPowerSources(printed string) string {
	switch {
	case strings.Contains(printed, "InternalBattery"):
		return Laptop
	case strings.Contains(printed, "drawing from"):
		return Desktop
	}
	return ""
}

// ofPlatformRole reads a Windows POWER_PLATFORM_ROLE.
func ofPlatformRole(role uintptr) string {
	switch role {
	case 2, 8: // PlatformRoleMobile, PlatformRoleSlate
		return Laptop
	case 1, 3: // PlatformRoleDesktop, PlatformRoleWorkstation
		return Desktop
	}
	return ""
}

// ofChassis reads the chassis type a computer's firmware states (SMBIOS 7.4.1).
func ofChassis(stated string) string {
	n, err := strconv.Atoi(strings.TrimSpace(stated))
	if err != nil {
		return ""
	}
	switch n {
	case 8, 9, 10, 14, 30, 31, 32: // portable, laptop, notebook, sub notebook, tablet, convertible, detachable
		return Laptop
	case 3, 4, 5, 6, 7, 13, 15, 16, 35: // desktops and towers, all in one, space-saving, lunch box, mini PC
		return Desktop
	}
	return ""
}
