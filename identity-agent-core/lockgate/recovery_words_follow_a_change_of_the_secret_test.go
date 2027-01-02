package lockgate

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"identity-agent-core/secureenclave"
)

// Recovery words given while the identity secret changes, at whichever step of the change, open afterwards and after a
// start, and the secret can be changed again. A change that stops at that step is finished at the next start, and the
// words given then open too.
func TestRecoveryWordsGivenWhileTheSecretChangesOpenAfterwards(t *testing.T) {
	type give = func(dataDir string, words []byte) error
	type read = func(dataDir string) ([]byte, error)
	for _, slot := range []struct {
		name           string
		store, replace give
		load           read
	}{
		{"in force", secureenclave.StoreRecoveryPhrase, secureenclave.ReplaceRecoveryPhrase, secureenclave.LoadRecoveryPhrase},
		{"moved to", secureenclave.StorePhraseMovingTo, secureenclave.ReplacePhraseMovingTo, secureenclave.LoadPhraseMovingTo},
	} {
		for _, at := range []string{"journalled", "seed", "record", "device-held"} {
			for _, replacing := range []bool{false, true} {
				for _, stops := range []bool{false, true} {
					name := slot.name + ", at " + at
					if replacing {
						name += ", in place of others"
					}
					if stops {
						name += ", where the change stops"
					}
					t.Run(name, func(t *testing.T) {
						r, _ := anOpenIdentity(t)
						words := thePhraseInForce
						act := slot.store
						if replacing {
							if err := slot.store(r.dir, thePhraseMovedTo); err != nil {
								t.Fatal(err)
							}
							act = slot.replace
						}
						reached := false
						given := make(chan error, 1)
						t.Cleanup(func() { afterStep = nil })
						afterStep = func(step string) error {
							if step != at {
								return nil
							}
							reached = true
							go func() { given <- act(r.dir, words) }()
							select { // the words are given the time to be kept in the middle of the change
							case err := <-given:
								given <- err
							case <-time.After(50 * time.Millisecond):
							}
							if stops {
								return errors.New("stopped")
							}
							return nil
						}
						err := r.s.ChangeSecret("", aLongSecret)
						afterStep = nil
						if !reached || (err != nil) != stops {
							t.Fatalf("the change: step reached %v, %v", reached, err)
						}
						select {
						case err := <-given:
							if err != nil {
								t.Fatalf("the words were not kept: %v", err)
							}
						case <-time.After(10 * time.Second):
							t.Fatal("the words are still not kept after the change")
						}
						opens := func(when string) {
							t.Helper()
							if got, err := slot.load(r.dir); err != nil || !bytes.Equal(got, words) {
								t.Errorf("%s the words do not open: %v", when, err)
							}
						}
						if !stops {
							opens("after the change")
						}
						r.startedAgain()
						opens("after a start")
						if err := r.s.ChangeSecret(aLongSecret, "another long secret"); err != nil {
							t.Errorf("the secret cannot be changed again: %v", err)
						}
						opens("after the next change")
					})
				}
			}
		}
	}
}
