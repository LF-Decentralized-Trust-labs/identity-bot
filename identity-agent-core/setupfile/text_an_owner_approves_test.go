package setupfile

import "testing"

// Text an owner approves outside a set-up file is judged by the pinned facts
// alone: a joiner is shown where it shapes a word (Persian, a conjunct, the
// Bengali ra with ya-phala, a whole listed emoji sequence) and nowhere else.
func TestAJoinerIsShownOnlyWhereItShapesTheWord(t *testing.T) {
	joinerAt := func(s string) (rs []rune, i int) {
		rs = []rune(s)
		for i = range rs {
			if rs[i] == zwj || rs[i] == zwnj {
				return rs, i
			}
		}
		t.Fatalf("%q holds no joiner", s)
		return nil, 0
	}
	for _, s := range []string{"می‌خواهم", "ශ්‍රී", "র‍্যাব", "👩‍💻", "🏳️‍🌈", "👩🏽‍💻", "🧑‍🤝‍🧑"} {
		if rs, i := joinerAt(s); !ShownAsItselfAt(rs, i) {
			t.Errorf("the joiner in %q is refused", s)
		}
	}
	for _, s := range []string{"ket‍tle", "دا‌ود", "د‌ر", "😀‍😀", "👨‍👩", "ক‍খ", "‍💻"} {
		if rs, i := joinerAt(s); ShownAsItselfAt(rs, i) {
			t.Errorf("the joiner in %q is shown", s)
		}
	}
	for _, r := range []rune{' ', ' ', '　', ' ', '\t'} {
		if !IsSpace(r) {
			t.Errorf("U+%04X is not a space", r)
		}
	}
	if IsSpace('a') || IsSpace('​') {
		t.Error("a letter or a zero-width space is taken for a space")
	}
}
