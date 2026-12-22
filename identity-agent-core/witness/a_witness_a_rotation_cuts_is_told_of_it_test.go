package witness

import (
	"encoding/base64"
	"maps"
	"testing"
)

func signedEventsOf(raw ...[]byte) []SignedEvent {
	out := make([]SignedEvent, 0, len(raw))
	for _, r := range raw {
		out = append(out, SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(r)})
	}
	return out
}

// Each witness a rotation cut is found at the last rotation that cut it, and a
// witness cut and named again since is not cut.
func TestEachWitnessCutIsFoundAtTheRotationThatLastCutIt(t *testing.T) {
	aid := "ECut"
	events := signedEventsOf(
		inceptionOf(aid, []string{"BA", "BB"}, 1),
		rotationOf(aid, 1, []string{"BA"}, []string{"BC"}, 1),
		interactionOf(aid, 2),
		rotationOf(aid, 3, []string{"BB"}, []string{"BA"}, 1),
		rotationOf(aid, 4, []string{"BC"}, nil, 1),
	)
	got := witnessesCut(aid, events)
	want := map[string]int{"BB": 3, "BC": 4}
	if !maps.Equal(got, want) {
		t.Fatalf("witnesses cut: %v, want %v", got, want)
	}
}

// A log that names the same witnesses throughout cut none, and a log that
// cannot be read whole gives no list at all.
func TestNoWitnessIsCutWhereNoneWasOrTheLogCannotBeRead(t *testing.T) {
	aid := "EKept"
	if got := witnessesCut(aid, signedEventsOf(inceptionOf(aid, []string{"BA"}, 1), interactionOf(aid, 1))); len(got) != 0 {
		t.Fatalf("a log that never changed its witnesses cut %v", got)
	}
	unreadable := signedEventsOf(inceptionOf(aid, []string{"BA", "BB"}, 1), rotationOf(aid, 1, []string{"BA"}, nil, 1))
	unreadable = append(unreadable, SignedEvent{RawBytesB64: "not base64!"})
	if got := witnessesCut(aid, unreadable); got != nil {
		t.Fatalf("a log that cannot be read whole cut %v", got)
	}
}
