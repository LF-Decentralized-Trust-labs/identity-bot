package computerform

import "golang.org/x/sys/windows"

func look() string {
	role := windows.NewLazySystemDLL("powrprof.dll").NewProc("PowerDeterminePlatformRoleEx")
	if role.Find() != nil {
		return ""
	}
	const version2 = 2 // POWER_PLATFORM_ROLE_V2, which knows a tablet
	r, _, _ := role.Call(version2)
	return ofPlatformRole(r)
}
