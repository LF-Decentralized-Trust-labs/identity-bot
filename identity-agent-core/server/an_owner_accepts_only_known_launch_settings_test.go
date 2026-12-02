package server

import (
	"encoding/binary"
	"net/http"
	"strings"
	"testing"

	"identity-agent-core/buildmode"
	"identity-agent-core/store"
)

// launchedWith is the vendor's chip signing a genuine report at measurement
// m, launched as the build under test launches a machine and then changed by
// change before it is signed. So the report passes every other check: it
// chains to the vendor, it is bound to the offered keys, and it carries the
// debug marker this build expects.
func (v *aHardwareVendor) launchedWith(t *testing.T, m byte, change func(raw []byte)) func(string) []byte {
	return func(value string) []byte {
		raw := syntheticReport(value, m)
		change(raw)
		return signedLaunched(t, v.chip, raw)
	}
}

// Launch settings nobody has accepted, each applied to an otherwise
// acceptable report.
var launchSettingsNobodyAccepted = map[string]struct {
	change func(raw []byte)
	says   string
}{
	"a migration agent allowed": {func(raw []byte) {
		binary.LittleEndian.PutUint64(raw[0x08:], binary.LittleEndian.Uint64(raw[0x08:])|1<<18)
	}, "does not accept"},
	"a setting a later firmware defines": {func(raw []byte) {
		binary.LittleEndian.PutUint64(raw[0x08:], binary.LittleEndian.Uint64(raw[0x08:])|1<<21)
	}, "does not accept"},
	"a setting beyond the low 32 bits": {func(raw []byte) {
		binary.LittleEndian.PutUint64(raw[0x08:], binary.LittleEndian.Uint64(raw[0x08:])|1<<40)
	}, "does not accept"},
	"a migration agent's report id": {func(raw []byte) {
		for i := 0x160; i < 0x180; i++ {
			raw[i] = 0x5A
		}
	}, "migration agent"},
}

// An owner in either build refuses to found, through POST /api/pairing/adopt,
// on a genuine machine at a measurement it lists whose launch settings are
// not on its list: the measurement does not cover them, so the same software
// launched with a migration agent measures the same.
func TestAnOwnerNeverFoundsOnAMachineLaunchedWithSettingsItDoesNotAccept(t *testing.T) {
	for name, c := range launchSettingsNobodyAccepted {
		t.Run(name, func(t *testing.T) {
			vendor := aHardwareVendorStandIn(t)
			m, owner, code := aFoundingOffering(t, vendor.launchedWith(t, anUnlistedMeasurement, c.change), vendor,
				launchedAt(anUnlistedMeasurement))
			rec, a := adopt(t, owner, m.srv.URL, code, "")
			notFounded(t, m, rec, a, "an owner founded on a machine launched with "+name)
			if a.State != store.AttemptRefused || a.Reason != "attestation_refused" || !strings.Contains(a.Error, c.says) {
				t.Fatalf("the refusal is not the launch settings': %s", rec.Body.String())
			}
		})
	}
}

// The same machine launched as this build launches one is founded, so the
// refusals above are the settings' and nothing else's.
func TestAnOwnerFoundsOnAMachineLaunchedWithTheSettingsItAccepts(t *testing.T) {
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.launchedWith(t, anUnlistedMeasurement, func([]byte) {}), vendor,
		launchedAt(anUnlistedMeasurement))
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptFounded {
		t.Fatalf("an owner did not found on a machine launched as its build launches one (dev=%v): %s",
			buildmode.IsDev(), rec.Body.String())
	}
}

// A restore's look, POST /api/restore/device/look, refuses the same machines,
// saying launch_settings_not_accepted.
func TestARestoreLookRefusesAMachineLaunchedWithSettingsItDoesNotAccept(t *testing.T) {
	for name, c := range launchSettingsNobodyAccepted {
		t.Run(name, func(t *testing.T) {
			vendor := aHardwareVendorStandIn(t)
			w := aCheckOfABackup(t)
			if code := w.told(t, store.ExchangeKindBackupCheck); code != http.StatusOK {
				t.Fatalf("expect: %d", code)
			}
			code, _ := w.begun(t)
			hardwareThatGives(t, vendor.launchedWith(t, stubBoxMeasurement, c.change))
			vendor.checks(w.owner)
			st, out := w.looked(t, code)
			if st != http.StatusUnprocessableEntity || out["code"] != "launch_settings_not_accepted" {
				t.Fatalf("a look did not refuse a machine launched with %s: %d %v", name, st, out)
			}
		})
	}
}
