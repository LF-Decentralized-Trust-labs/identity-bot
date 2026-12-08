package recovery

import (
	"bytes"
	"testing"
)

// The recovery words that open an archive give a seed, a person's own root,
// and a seal key with its owner bytes. A
// payload's Wipe overwrites them with everything else it holds.
func TestWipeClearsWhatTheWordsGave(t *testing.T) {
	seed, key, owner := bytes.Repeat([]byte{7}, 64), bytes.Repeat([]byte{8}, 32), bytes.Repeat([]byte{9}, 32)
	p := &RestoredPayload{wordsSeed: seed, wordsSealKey: key, wordsSealOwnerBytes: owner}
	p.Wipe()
	for name, b := range map[string][]byte{"the words' seed": seed, "the seal key": key, "the owner bytes": owner} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("%s was left in memory after Wipe", name)
		}
	}
	if p.wordsSeed != nil || p.wordsSealKey != nil || p.wordsSealOwnerBytes != nil {
		t.Error("the payload still points at what the words gave")
	}
}
