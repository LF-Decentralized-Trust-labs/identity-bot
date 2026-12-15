// Package keyevent says whether bytes could be read as a KERI message.
package keyevent

import "regexp"

// versionString is a KERI version string in any serialisation, CESR 1.0 or
// 2.0, including keripy 2.0's form with a protocol and a genus version
// (KERICAACAAJSONAAEt.). A parser sniffs for it near the start of the bytes before anything
// else, and keripy looks for it within the first twelve.
var versionString = regexp.MustCompile(
	`KERI(?:[0-9a-f]{2}(?:JSON|CBOR|MGPK|CESR)[0-9a-f]{6}_|[A-Za-z0-9_-]{3,6}(?:JSON|CBOR|MGPK|CESR)[A-Za-z0-9_-]{4}\.)`)

// sniffWindow is how far into the bytes a version string may begin and still
// be found by a parser that sniffs, as keripy's does.
const sniffWindow = 12

// ReadsAsOne reports whether a KERI parser could take raw for a KERI message,
// a key event among them: a KERI version string, in JSON, CBOR, MessagePack
// or CESR, beginning within the first sniffWindow bytes. It errs towards
// yes. A key whose purpose is not to sign key events must never sign bytes for
// which this is true, beyond the one founding event it is made for.
//
// It is not keri-go's ParseEvent, and must not be replaced by it. ParseEvent
// reads strictly, as this core needs to read what it is sent: only the JSON
// serialisation, the version string at its fixed offset, a known message type.
// This answers the opposite question, whether any KERI parser that sniffs, in
// any serialisation, might take the bytes for a message, so it errs towards yes
// where ParseEvent errs towards no.
func ReadsAsOne(raw []byte) bool {
	// The longest version string, keripy 2.0's, is 19 characters.
	end := sniffWindow + 19
	if len(raw) < end {
		end = len(raw)
	}
	loc := versionString.FindIndex(raw[:end])
	return loc != nil && loc[0] <= sniffWindow
}
