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
	// CodeArchiveReplaced is an archive that is not as its writer left it: a
	// machine-signed one whose signature does not hold, or one marked from
	// recovery words that the words given open while its mark was not made
	// with them. A seed mark the words do not reproduce, on an archive those
	// words open no way into, gets words_do_not_open.
	CodeArchiveReplaced = "archive_replaced"
	// CodeArchiveUnattributed is an archive that carries nothing saying who
	// wrote it.
	CodeArchiveUnattributed = "archive_unattributed"
	// CodeWriterKeyMismatch is a machine-signed archive whose writer key is not
	// the one the restoring Identity Agent expected.
	CodeWriterKeyMismatch = "writer_key_mismatch"
	// CodeSharesDoNotOpen is enough shares, at least one of which is not the
	// share its holder was given. The words opened the envelope first.
	CodeSharesDoNotOpen = "shares_do_not_open"
	// CodePassphraseDidNotOpen is a wrong passphrase on an archive that needs
	// both factors. The words opened a key slot first.
	CodePassphraseDidNotOpen = "passphrase_did_not_open"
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
//
// Two limits, each with a known fix that is not built.
//
// Some refusals of an archive, met with the right words, are still answered
// words_do_not_open when a recovery is finished: an archive in a newer format,
// one marked in a way this build does not know, one whose header is not in
// the form this software writes, one whose mark or signature is unreadable, a
// file that is cut short or is not an archive, and an unmarked archive whose
// body fails authentication. Checking an archive and starting a recovery
// refuse each of them before a recovery can wait, so it can happen only when
// the archive a waiting recovery stored was changed after it started. The fix
// is a typed error and a code for each.
//
// Where an archive carries no mark made from recovery words and is opened
// through a slot the words unlock, checking it or starting a recovery with
// wrong words answers with no code, while finishing one answers
// words_do_not_open. The fix is for a slot that does not open to be the words
// refusal there too.
func RefusalCode(err error) string {
	var needs *ErrNeedsShares
	var badShares *ErrSharesDoNotOpen
	switch {
	case errors.Is(err, ErrNotARecoveryPhrase):
		return CodeNotARecoveryPhrase
	case errors.As(err, &badShares):
		return CodeSharesDoNotOpen
	case errors.Is(err, ErrPassphraseDidNotOpen):
		return CodePassphraseDidNotOpen
	case errors.As(err, &needs):
		return CodeNeedsShares
	case errors.Is(err, ErrWordsDoNotOpen), errors.Is(err, ErrNoSealKeyFromTheseWords),
		errors.Is(err, ErrSealedToAnOwnerByPosition):
		return CodeWordsDoNotOpen
	case errors.Is(err, ErrPassphraseRequired):
		return CodePassphraseRequired
	case errors.Is(err, ErrNoRecordOfItsMachines):
		return CodeNoRecordOfItsMachines
	case errors.Is(err, ErrNoOwnerToSealTo):
		return CodeNoOwnerKeyToSealTo
	case errors.Is(err, ErrArchiveAltered), errors.Is(err, ErrMarkNotMadeWithTheseWords):
		return CodeArchiveReplaced
	case errors.Is(err, ErrArchiveUnattributed):
		return CodeArchiveUnattributed
	case errors.Is(err, ErrWriterKeyMismatch):
		return CodeWriterKeyMismatch
	}
	return ""
}
