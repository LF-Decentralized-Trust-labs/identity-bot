package oneform

import "testing"

// The one form escapes U+2028 and U+2029, and every control character, as
// Go's encoder does, and leaves <, > and & as they are. An independent
// implementation of the archive text has to write the same bytes; the archive
// vectors' checker (contracts/check_archive_of_identity_vectors.py) asserts
// this very answer.
func TestTheOneFormEscapesAsGoDoes(t *testing.T) {
	got := string(Unchecked(map[string]string{"b": "\u2028\u2029<>&\b\x01\"\\", "a": "\u00e9"}))
	want := "{\"a\":\"\u00e9\",\"b\":\"\\u2028\\u2029<>&\\b\\u0001\\\"\\\\\"}"
	if got != want {
		t.Fatalf("the one form is\n%s\nwant\n%s", got, want)
	}
}
