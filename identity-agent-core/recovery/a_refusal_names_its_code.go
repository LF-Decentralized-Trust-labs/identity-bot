package recovery

import (
	"errors"

	"identity-agent-core/backup"
	"identity-agent-core/foundingproof"
)

// The codes of the refusals a front end has to tell apart from others that
// share a status. They ride in an HTTP error body's "code" field beside the
// sentence, so a client keys on them instead of on English wording that can
// change. A sentence stays as it is; the code is what a screen matches on.

const (
	// CodeHeldForDuress is a recovery the identity's duress policy is giving
	// time to be noticed and stopped.
	CodeHeldForDuress = "held_for_duress"
	// CodeCancelWindowActive is a recovery still inside the cancel window
	// before it may be activated.
	CodeCancelWindowActive = "cancel_window_active"
	// CodeActivationInProgress is a second activation of a session while one
	// is running.
	CodeActivationInProgress = "activation_in_progress"
	// CodeWordsDoNotOpen is the words given to finish a recovery that do not
	// open the archive.
	CodeWordsDoNotOpen = "words_do_not_open"
	// CodeIncrementalBackup is an archive holding only what changed since the
	// last backup, which cannot be restored on its own.
	CodeIncrementalBackup = "incremental_backup"
	// CodeSeedDoesNotMakeThisKey is a restore whose root seed is not shown to
	// make its identity's key (foundingproof.Code).
	CodeSeedDoesNotMakeThisKey = foundingproof.Code
	// CodeNotOnThisKindOfDevice is a restore whose root seed this kind of
	// device does not take.
	CodeNotOnThisKindOfDevice = "not_on_this_kind_of_device"
	// CodeNotARecoveryPhrase is words that are not a recovery phrase at all (a
	// word not in the list, a checksum that does not match), told apart from
	// a phrase that is one and does not open this archive.
	CodeNotARecoveryPhrase = backup.CodeNotARecoveryPhrase
	// CodeAnotherIdentityIsHeld is a restore onto a device that holds an
	// identity other than the archive's.
	CodeAnotherIdentityIsHeld = "another_identity_is_held"
	// CodeTheWordsHeldDoNotMakeThisSeed is a restore that would store a root
	// seed the recovery words the device holds do not make.
	CodeTheWordsHeldDoNotMakeThisSeed = "the_words_held_do_not_make_this_seed"
	// CodeAnotherRecoveryIsUnderWay is anything that would bring an identity
	// or a root seed here while an earlier recovery has begun and not ended.
	CodeAnotherRecoveryIsUnderWay = "another_recovery_is_under_way"
	// CodeADifferentSeedIsHeld is a restore onto a device that holds a root
	// seed other than the archive's, which the restore does not replace.
	CodeADifferentSeedIsHeld = "a_different_root_seed_is_established"
)

// RefusalCode names the refusal err is, in the words above, or is empty when
// err is not one of this package's coded refusals.
//
// A refusal wrapped in another one — the words refusal wraps whatever the
// archive refused with — answers with the inner refusal's code, which is the
// more specific of the two.
func RefusalCode(err error) string {
	var held *ErrHeldForDuress
	var window *ErrCancelWindowActive
	var words *ErrWordsDoNotOpen
	var kind *ErrNotOnThisKindOfDevice
	var different *ErrADifferentSeedIsHeld
	var another *ErrAnotherIdentityIsHeld
	var owners *ErrTheOwnersApproveThisRestore
	var underWay *ErrAnotherRecoveryIsUnderWay
	switch {
	case errors.As(err, &underWay):
		return CodeAnotherRecoveryIsUnderWay
	case errors.As(err, &owners):
		return CodeTheOwnersApproveThisRestore
	case errors.Is(err, backup.ErrNotARecoveryPhrase):
		return CodeNotARecoveryPhrase
	case errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey):
		return CodeSeedDoesNotMakeThisKey
	case errors.As(err, &kind):
		return CodeNotOnThisKindOfDevice
	case errors.As(err, &different):
		return CodeADifferentSeedIsHeld
	case errors.As(err, &another):
		return CodeAnotherIdentityIsHeld
	case errors.Is(err, ErrTheWordsHeldDoNotMakeThisSeed):
		return CodeTheWordsHeldDoNotMakeThisSeed
	case errors.As(err, &held):
		return CodeHeldForDuress
	case errors.As(err, &window):
		return CodeCancelWindowActive
	case errors.As(err, &words):
		return CodeWordsDoNotOpen
	case errors.Is(err, ErrActivationInProgress):
		return CodeActivationInProgress
	case errors.Is(err, ErrIncrementalBackup):
		return CodeIncrementalBackup
	}
	return ""
}
