// Package keyevent says whether bytes would be read as a KERI key event.
package keyevent

import keri "github.com/grapeid/keri-go"

// ReadsAsOne reports whether a KERI parser would read raw as a key event: a
// KERI version string at the place a parser reads it first, and an event of
// a kind a key event log holds. A key whose purpose is not to sign key events
// must never sign bytes for which this is true, beyond the one founding event
// it is made for.
func ReadsAsOne(raw []byte) bool {
	proto, _, err := keri.DetectVersion(raw)
	if err != nil || proto != "KERI" {
		return false
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return false
	}
	switch ev.Ilk {
	case "icp", "rot", "ixn", "dip", "drt":
		return true
	}
	return false
}
