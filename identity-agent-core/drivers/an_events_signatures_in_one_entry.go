package drivers

import keri "github.com/grapeid/keri-go"

// OneEntryForAnEvent is an event's controller signatures as one entry of a
// list served beside a key log, one entry per event: the signature itself when
// one key signed, and when several did, every signature as one counted group of
// controller indexed signatures (the KERI attachment that carries them). A
// reader that takes one signature per event reads a one-key log as before; an
// event several keys signed is served whole, never as its first signature.
//
// An entry that cannot be framed (a signature that is not an indexed one) is
// served as the first signature, which verifies alone or not at all.
func OneEntryForAnEvent(sigs []string) string {
	switch len(sigs) {
	case 0:
		return ""
	case 1:
		return sigs[0]
	}
	group, err := keri.AttachControllerSigs(sigs)
	if err != nil {
		return sigs[0]
	}
	return string(group)
}

// SignaturesOfAnEntry is every signature one entry of such a list holds: the
// signatures of a counted group, or the entry itself.
func SignaturesOfAnEntry(entry string) []string {
	if entry == "" {
		return nil
	}
	if sigs, ok := ControllerSignatureGroup(entry); ok {
		return sigs
	}
	return []string{entry}
}

// SignaturesOfEntries is SignaturesOfAnEntry of each entry, one list per event.
func SignaturesOfEntries(entries []string) [][]string {
	out := make([][]string, len(entries))
	for i, e := range entries {
		out[i] = SignaturesOfAnEntry(e)
	}
	return out
}
