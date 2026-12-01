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
)

// RefusalCode names the refusal err is, in the words above, or is empty when
// err is not one of this package's coded refusals.
//
// It reads through the wrappers a restore puts around an open failure, so a
// code survives being carried up to the route that answers it.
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
	}
	return ""
}
