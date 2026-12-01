package backup

import "errors"

// The codes of the refusals a front end has to tell apart from others that
// share a status. They ride in an HTTP error body's "code" field beside the
// sentence, so a client keys on them instead of on English wording that can
// change. A sentence stays as it is; the code is what a screen matches on.

const (
	// CodeNeedsShares is the answer to the right words that are not enough:
	// the archive is protected by shares and has to be told who to ask.
	CodeNeedsShares = "needs_shares"
	// CodeWordsDoNotOpen is the wrong words, whether the envelope the words
	// open or a sealed slot they must open is what refused them.
	CodeWordsDoNotOpen = "words_do_not_open"
	// CodePassphraseRequired is an archive whose two factors include a
	// passphrase, opened with none given.
	CodePassphraseRequired = "passphrase_required"
	// CodeNoRecordOfItsMachines is a machine-signed archive refused because
	// this Identity Agent has no record of which machines the identity has.
	CodeNoRecordOfItsMachines = "no_record_of_machines"
	// CodeNoOwnerKeyToSealTo is an owner's copy refused because this machine
	// was never given an owner's key to seal a backup to.
	CodeNoOwnerKeyToSealTo = "no_owner_key_to_seal_to"
	// CodeArchiveReplaced is a machine-signed archive whose signature does not
	// hold. Only that gets it; a seed mark the words do not reproduce gets
	// words_do_not_open.
	CodeArchiveReplaced = "archive_replaced"
	// CodeArchiveUnattributed is an archive that carries nothing saying who
	// wrote it.
	CodeArchiveUnattributed = "archive_unattributed"
	// CodeWriterKeyMismatch is a machine-signed archive whose writer key is not
	// the one the restoring Identity Agent expected.
	CodeWriterKeyMismatch = "writer_key_mismatch"
)

// RefusalCode names the refusal err is, in the words above, or is empty when
// err is not one of this package's coded refusals.
//
// It reads through the wrappers a restore puts around an open failure, so a
// code survives being carried up to the route that answers it.
//
// A code is a hint for a screen, not evidence. Before the words are proved,
// which refusal comes back is chosen by the archive's own unproved header and
// by the writer key the request supplies, so a code never shows that the words
// were right or that the archive has the origin it claims. That is accepted by
// design: the codes tell a screen what to say next, while the proof that
// matters is the successful open that follows.
func RefusalCode(err error) string {
	var needs *ErrNeedsShares
	switch {
	case errors.As(err, &needs):
		return CodeNeedsShares
	case errors.Is(err, ErrWordsDoNotOpen), errors.Is(err, ErrNoSealKeyFromTheseWords):
		return CodeWordsDoNotOpen
	case errors.Is(err, ErrPassphraseRequired):
		return CodePassphraseRequired
	case errors.Is(err, ErrNoRecordOfItsMachines):
		return CodeNoRecordOfItsMachines
	case errors.Is(err, ErrNoOwnerToSealTo):
		return CodeNoOwnerKeyToSealTo
	case errors.Is(err, ErrArchiveAltered):
		return CodeArchiveReplaced
	case errors.Is(err, ErrArchiveUnattributed):
		return CodeArchiveUnattributed
	case errors.Is(err, ErrWriterKeyMismatch):
		return CodeWriterKeyMismatch
	}
	return ""
}
