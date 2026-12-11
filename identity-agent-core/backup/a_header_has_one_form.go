package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// A header has one form.
//
// The identity's signature covers what the header means, and a file is bytes.
// Two files whose headers decode alike but differ on disk (one carrying a
// member the decoder drops, one carrying a duplicate member whose first copy
// is a lie) would both check, and a parser that takes the first duplicate
// would then read something the signature never covered. So a header is taken
// only when its bytes are exactly what encoding it again produces.

// ErrHeaderNotCanonical is a header that is not in its one form: a duplicate
// or unknown member, another order or spelling, null for an empty list, or a
// member its format version never carries.
var ErrHeaderNotCanonical = errors.New("this archive's header is not in the form this software writes")

// manifestIsCanonical refuses a file whose header bytes are not what encoding
// this header produces.
//
// Skipped when there are no raw bytes, which is an archive assembled in memory
// and not read from a file: there is nothing to disagree with there.
func manifestIsCanonical(arch *ArchiveFile) error {
	if len(arch.RawManifest) == 0 {
		return nil
	}
	m := arch.Manifest
	canonical, err := json.Marshal(m)
	if err != nil {
		return err
	}
	// A header signed by its identity has one spelling of an empty array,
	// [], and Go reads null back as null, so the comparison below would let
	// the second spelling through.
	if CarriesTheIdentitysSignature(m) && (m.Tiers == nil || m.Sections == nil || m.KeySlots == nil) {
		return fmt.Errorf("%w: it writes an empty list as null, and a header signed by its identity writes it as []",
			ErrHeaderNotCanonical)
	}
	// From version 3 a header says nothing more of who wrote it than its
	// identity's signature: the members an earlier version marked its writer
	// with are never written, so one that carries them was not written by
	// this software.
	if m.FormatVersion >= formatVersionSigned && (m.WrittenBy != "" || m.WriterKeyB64 != "" || m.AuthTagB64 != "") {
		return fmt.Errorf("%w: it says format %d and carries a writer's mark, which that format never does",
			ErrHeaderNotCanonical, m.FormatVersion)
	}
	if !bytes.Equal(canonical, arch.RawManifest) {
		return fmt.Errorf("%w, so part of it is not covered by its identity's signature", ErrHeaderNotCanonical)
	}
	return nil
}

// HeaderIsCanonical refuses a header that is not in its one form
// (contracts/recovery/recovery-exchange.md): a duplicate or unknown member,
// another order or spelling, or null for an empty list where the identity's
// fields are present.
func HeaderIsCanonical(arch *ArchiveFile) error { return manifestIsCanonical(arch) }
