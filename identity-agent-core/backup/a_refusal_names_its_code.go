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
	// open, a key slot or a sealed slot they must open is what refused them.
	CodeWordsDoNotOpen = "words_do_not_open"
	// CodePassphraseRequired is an archive whose two factors include a
	// passphrase, opened with none given.
	CodePassphraseRequired = "passphrase_required"
	// CodeNoOwnerKeyToSealTo is an owner's copy refused because this machine
	// was never given an owner's key to seal a backup to.
	CodeNoOwnerKeyToSealTo = "no_owner_key_to_seal_to"
	// CodeSharesDoNotOpen is enough shares, at least one of which is not the
	// share its holder was given. The words opened the envelope first.
	CodeSharesDoNotOpen = "shares_do_not_open"
	// CodePassphraseDidNotOpen is a wrong passphrase on an archive that needs
	// both factors. The words opened a key slot first.
	CodePassphraseDidNotOpen = "passphrase_did_not_open"

	// CodeNoRoomForACopy is a copy not made because the volume the Identity
	// Agent keeps its data on has not the room for it. Nothing was written.
	// Its error says what was removed first, where anything was.
	CodeNoRoomForACopy = "no_room_for_a_copy"
	// CodeABackupDidNotFinish is a backup not begun again yet, because the
	// last one of its kind did not finish.
	CodeABackupDidNotFinish = "a_backup_did_not_finish"
	// CodeTheOwnersChanged is a copy not handed over because the owners
	// changed while it was made. Asking again makes one for the owners now.
	CodeTheOwnersChanged = "the_owners_changed"

	// What a restore refuses an archive with before it believes anything in
	// it (an_archive_is_signed_by_its_identity.go). Each is about the file:
	// giving the words again changes nothing. Where the recovery exchange's
	// contract names the same refusal, the code is the contract's.

	// CodeNotAnArchive is a file that is not a backup at all.
	CodeNotAnArchive = "not_an_archive"
	// CodeArchiveDamaged is a file that ends inside its header, or whose
	// header cannot be read or gives passphrase settings outside the limits.
	CodeArchiveDamaged = "archive_damaged"
	// CodeNewerThanThisSoftware is an archive in a newer format.
	CodeNewerThanThisSoftware = "archive_newer_than_this_software"
	// CodeHeaderNotCanonical is a header that is not in its one form.
	CodeHeaderNotCanonical = "header_not_canonical"
	// CodeArchiveNotSigned is an archive without its identity's signature:
	// one made before archives were signed, or one somebody else made.
	CodeArchiveNotSigned = "archive_not_signed"
	// CodeCiphertextMismatch is a body cut short or changed: it is not the
	// one the header names.
	CodeCiphertextMismatch = "ciphertext_mismatch"
	// CodeContentKeyMismatch is a content key the header does not commit to.
	CodeContentKeyMismatch = "content_key_mismatch"
	// CodeNotThisIdentity is an archive whose own key log is not the log of
	// the identity its header names.
	CodeNotThisIdentity = "not_this_identity"
	// CodeArchiveNotInLog is a header whose place is not in its identity's
	// key log.
	CodeArchiveNotInLog = "archive_not_in_log"
	// CodeIdentitySignatureInvalid is a signature that does not check.
	CodeIdentitySignatureInvalid = "identity_signature_invalid"
	// CodeNotTheMachinesKey is a signature by a key of the identity other
	// than the writing Identity Agent's own.
	CodeNotTheMachinesKey = "not_the_machines_key"
)

// IsAboutTheFile reports whether err refuses an archive for what the file is,
// whatever words, shares or passphrase are given with it: it is not a backup,
// is damaged or cut short, is newer than this software, is not signed by its
// identity, or its signature does not hold. A screen that asked for the words
// again on one of these would have a person retype them for nothing.
func IsAboutTheFile(err error) bool {
	for _, about := range []error{ErrNotAnArchive, ErrArchiveDamaged, ErrNewerThanThisSoftware,
		ErrHeaderNotCanonical, ErrArchiveNotSigned, ErrCiphertextMismatch, ErrContentKeyMismatch,
		ErrNotThisIdentity, ErrArchiveNotInLog, ErrIdentitySignatureInvalid, ErrNotTheMachinesKey} {
		if errors.Is(err, about) {
			return true
		}
	}
	return false
}

// RefusalCode names the refusal err is, in the words above, or is empty when
// err is not one of this package's coded refusals.
//
// It reads through the wrappers a restore puts around an open failure, so a
// code survives being carried up to the route that answers it.
//
// A code is a hint for a screen, not evidence. Which refusal comes back
// before the signature is checked is chosen by the archive's own unproved
// header, so a code never shows that the words were right or that the archive
// has the origin it claims: the proof that matters is the successful open
// that follows.
func RefusalCode(err error) string {
	var needs *ErrNeedsShares
	var badShares *ErrSharesDoNotOpen
	var noRoom *ErrNoRoomForACopy
	var didNotFinish *ErrABackupDidNotFinish
	switch {
	case errors.As(err, &noRoom):
		return CodeNoRoomForACopy
	case errors.As(err, &didNotFinish):
		return CodeABackupDidNotFinish
	case errors.Is(err, ErrTheOwnersChangedMeanwhile):
		return CodeTheOwnersChanged
	case errors.Is(err, ErrNotARecoveryPhrase):
		return CodeNotARecoveryPhrase
	case errors.Is(err, ErrNotAnArchive):
		return CodeNotAnArchive
	case errors.Is(err, ErrArchiveDamaged):
		return CodeArchiveDamaged
	case errors.Is(err, ErrNewerThanThisSoftware):
		return CodeNewerThanThisSoftware
	case errors.Is(err, ErrHeaderNotCanonical):
		return CodeHeaderNotCanonical
	case errors.Is(err, ErrArchiveNotSigned):
		return CodeArchiveNotSigned
	case errors.Is(err, ErrCiphertextMismatch):
		return CodeCiphertextMismatch
	case errors.Is(err, ErrContentKeyMismatch):
		return CodeContentKeyMismatch
	case errors.Is(err, ErrNotThisIdentity):
		return CodeNotThisIdentity
	case errors.Is(err, ErrArchiveNotInLog):
		return CodeArchiveNotInLog
	case errors.Is(err, ErrNotTheMachinesKey):
		return CodeNotTheMachinesKey
	case errors.Is(err, ErrIdentitySignatureInvalid):
		return CodeIdentitySignatureInvalid
	case errors.As(err, &badShares):
		return CodeSharesDoNotOpen
	case errors.Is(err, ErrPassphraseDidNotOpen):
		return CodePassphraseDidNotOpen
	case errors.As(err, &needs):
		return CodeNeedsShares
	case errors.Is(err, ErrWordsDoNotOpen), errors.Is(err, ErrNoSealKeyFromTheseWords):
		return CodeWordsDoNotOpen
	case errors.Is(err, ErrPassphraseRequired):
		return CodePassphraseRequired
	case errors.Is(err, ErrNoOwnerToSealTo):
		return CodeNoOwnerKeyToSealTo
	}
	return ""
}
