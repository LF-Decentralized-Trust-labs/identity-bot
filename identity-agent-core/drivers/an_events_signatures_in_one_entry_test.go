package drivers

import (
	"slices"
	"strings"
	"testing"
)

func TestAnEventsSignaturesTravelAsOneEntry(t *testing.T) {
	a := "AA" + strings.Repeat("A", 86)
	b := "AB" + strings.Repeat("A", 86)
	c := "2AACAA" + strings.Repeat("A", 86)
	if got := OneEntryForAnEvent([]string{a}); got != a {
		t.Errorf("one signature is served as %q, not itself", got)
	}
	for _, sigs := range [][]string{{a, b}, {a, b, c}} {
		entry := OneEntryForAnEvent(sigs)
		if !strings.HasPrefix(entry, "-A") {
			t.Errorf("several signatures are served as %q, not one counted group", entry)
		}
		if got := SignaturesOfAnEntry(entry); !slices.Equal(got, sigs) {
			t.Errorf("read back %v, want %v", got, sigs)
		}
	}
	if got := SignaturesOfAnEntry(a); !slices.Equal(got, []string{a}) {
		t.Errorf("a lone signature read as %v", got)
	}
	// A group with anything after it, or short, is not read as a group.
	broken := OneEntryForAnEvent([]string{a, b}) + "x"
	if got := SignaturesOfAnEntry(broken); len(got) != 1 || got[0] != broken {
		t.Errorf("a malformed group read as %v", got)
	}
	if SignaturesOfAnEntry("") != nil {
		t.Error("an empty entry holds a signature")
	}
}
