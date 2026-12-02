package recovery

import "errors"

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
	switch {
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
