package recovery

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// Each refusal a front end must tell apart carries its own code, so a screen
// keys on the code rather than on the English sentence.
func TestEachRefusalNamesItsCode(t *testing.T) {
	heldByTime := DefaultDuressPolicy()
	heldByTime.Protection = DuressWait
	err := heldByTime.Held(time.Now(), nil, time.Now().Add(time.Hour))
	if got := RefusalCode(err); got != CodeHeldForDuress {
		t.Fatalf("a duress hold was named %q, want %q (%v)", got, CodeHeldForDuress, err)
	}

	if got := RefusalCode(&ErrCancelWindowActive{
		CompleteAfter: time.Now().Add(time.Hour), Remaining: time.Hour,
	}); got != CodeCancelWindowActive {
		t.Fatalf("an active cancel window was named %q, want %q", got, CodeCancelWindowActive)
	}

	if got := RefusalCode(ErrActivationInProgress); got != CodeActivationInProgress {
		t.Fatalf("an activation under way was named %q, want %q", got, CodeActivationInProgress)
	}

	wrongWords := &ErrWordsDoNotOpen{Err: errors.New("no key slot unlocked")}
	if got := RefusalCode(wrongWords); got != CodeWordsDoNotOpen {
		t.Fatalf("a wrong phrase was named %q, want %q (%v)", got, CodeWordsDoNotOpen, wrongWords)
	}

	if got := RefusalCode(errors.New("recovery session not found")); got != "" {
		t.Fatalf("an ordinary error was named %q", got)
	}
}

// The more specific refusal answers when it is wrapped in the words refusal,
// which is how Activate carries what the archive itself refused with.
func TestACodeSurvivesBeingWrapped(t *testing.T) {
	held := &ErrHeldForDuress{Reason: "this identity holds a recovery"}
	wrapped := &ErrWordsDoNotOpen{Err: held}
	if got := RefusalCode(wrapped); got != CodeHeldForDuress {
		t.Fatalf("a wrapped duress hold was named %q, want %q (%v)", got, CodeHeldForDuress, wrapped)
	}
}

// The words refusal says what it has always said, byte for byte, so a client
// that matches on today's words still matches. With no cause it gives the
// sentence alone and does not panic.
func TestTheWordsRefusalSaysWhatItAlwaysSaid(t *testing.T) {
	cause := errors.New("this archive requires a passphrase as well as a key, and none was given")
	if got, want := (&ErrWordsDoNotOpen{Err: cause}).Error(),
		"those words do not open this archive: this archive requires a passphrase as well as a key, and none was given"; got != want {
		t.Fatalf("the words refusal reads %q, want %q", got, want)
	}
	if got, want := fmt.Sprintf("%v", fmt.Errorf("those words do not open this archive: %w", cause)),
		(&ErrWordsDoNotOpen{Err: cause}).Error(); got != want {
		t.Fatalf("the words refusal reads %q, main's wrapper reads %q", want, got)
	}
	if got, want := (&ErrWordsDoNotOpen{}).Error(), "those words do not open this archive"; got != want {
		t.Fatalf("with no cause it reads %q, want %q", got, want)
	}
}
