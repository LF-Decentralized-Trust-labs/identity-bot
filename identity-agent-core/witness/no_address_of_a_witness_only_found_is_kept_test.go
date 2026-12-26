package witness

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// aLogThatCutsIts is a log whose rotation cuts the witness it was founded with
// and names another.
func aLogThatCutsIts(aid, cut, named string) []SignedEvent {
	events := signedEventsOf(inceptionOf(aid, []string{cut}, 1), rotationOf(aid, 1, []string{cut}, []string{named}, 1))
	for i := range events {
		events[i].CesrSignature = "0Bsig"
	}
	return events
}

// answersAt has s ask over no network: asked is every address it asked, and the
// witness with these keys answers its tip, signed, as holding what holds says.
func answersAt(t *testing.T, s *Service, w someWitnesses, key, aid string, holds func() HeldTip) (asked *[]string) {
	t.Helper()
	asked = &[]string{}
	s.PostEvent = func(_ context.Context, at string, _ []byte) (map[string]interface{}, error) {
		*asked = append(*asked, at)
		return map[string]interface{}{}, nil
	}
	s.FetchTip = func(_ context.Context, at string) (TipAnswer, error) {
		*asked = append(*asked, at)
		u, err := url.Parse(at)
		if err != nil {
			return TipAnswer{}, err
		}
		nonce, tip := u.Query().Get("nonce"), holds()
		return TipAnswer{AID: aid, Nonce: nonce, WitnessAID: key, SN: tip.SN, SAID: tip.SAID,
			Signature: w.receipt(key, TipStatement(aid, nonce, tip.SN, tip.SAID))}, nil
	}
	return asked
}

func placeOf(t *testing.T, events []SignedEvent, sn int) HeldTip {
	t.Helper()
	kept, last := keptPlaces(events)
	if sn > last || kept[sn] == "" {
		t.Fatalf("the log has no event at %d", sn)
	}
	return HeldTip{SN: sn, SAID: kept[sn]}
}

// A build whose list names a witness to be found sends it a log, and leaves
// nothing in the data folder from which a build whose lists do not name it could
// call it: not where the witness answered, not where it did not, and not after
// the log has cut it. A witness that may be chosen is called where it last was,
// as before.
func TestNoAddressOfAWitnessOnlyFoundIsLeftForAnotherBuild(t *testing.T) {
	for _, answers := range []bool{true, false} {
		for _, chosen := range []bool{false, true} {
			t.Run(fmt.Sprintf("answers %v, may be chosen %v", answers, chosen), func(t *testing.T) {
				w := witnessesOf(2)
				cut, named, aid := w.keys[0], w.keys[1], "ENames"
				events := aLogThatCutsIts(aid, cut, named)
				s, contacts := testService(t)
				asked := answersAt(t, s, w, cut, aid, func() HeldTip { return placeOf(t, events, 0) })
				if !answers {
					silent := s.FetchTip
					s.FetchTip = func(ctx context.Context, at string) (TipAnswer, error) {
						_, _ = silent(ctx, at)
						return TipAnswer{}, context.DeadlineExceeded
					}
				}
				listed := []BootstrapWitness{aWitnessAt(cut, "https://test-witness.example")}
				if chosen {
					withThePools(t, listed, nil)
				} else {
					withThePools(t, nil, listed)
				}
				s.BringUpToDate(t.Context(), aid, events[:1], []string{cut}, 1)
				if len(*asked) == 0 {
					t.Fatal("the first build did not find the witness, so this proves nothing")
				}
				raw, err := s.Store.GetConfig(keptAddressesKey(aid, cut))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(raw, "test-witness") != chosen {
					t.Errorf("kept of it: %q", raw)
				}

				// The other build, on what the first one kept.
				withThePools(t, nil, nil)
				other := NewService(s.Store, contacts, nil, BackendDesktop)
				other.PostEvent, other.FetchTip = s.PostEvent, s.FetchTip
				*asked = nil
				other.BringUpToDate(t.Context(), aid, events[:1], []string{cut}, 1)
				if len(*asked) != 0 {
					t.Errorf("while the log names it, the other build called %v", *asked)
				}
				other.TellWitnessesCut(t.Context(), aid, events, []string{named}, 1)
				if called := len(*asked) > 0; called != chosen {
					t.Errorf("once the log cut it, the other build called %v", *asked)
				}
			})
		}
	}
}

// A witness that may only be found is told once of the rotation that cut it, by
// the list, and not again, by the same program or by one started later.
func TestAWitnessOnlyFoundIsToldOnceThatItWasCut(t *testing.T) {
	w := witnessesOf(2)
	cut, named, aid := w.keys[0], w.keys[1], "ECuts"
	events := aLogThatCutsIts(aid, cut, named)
	s, contacts := testService(t)
	withThePools(t, nil, []BootstrapWitness{aWitnessAt(cut, "https://test-witness.example")})
	holds := placeOf(t, events, 0)
	asked := answersAt(t, s, w, cut, aid, func() HeldTip { return holds })
	s.BringUpToDate(t.Context(), aid, events[:1], []string{cut}, 1)

	// It now holds the rotation, and says so when it is told.
	holds = placeOf(t, events, 1)
	*asked = nil
	s.TellWitnessesCut(t.Context(), aid, events, []string{named}, 1)
	if len(*asked) == 0 {
		t.Fatal("it was not told of the rotation that cut it")
	}
	raw, err := s.Store.GetConfig(keptAddressesKey(aid, cut))
	if err != nil {
		t.Fatal(err)
	}
	if want := placeOf(t, events, 1).SAID; !strings.Contains(raw, want) || strings.Contains(raw, "test-witness") {
		t.Errorf("kept of it once told: %q, want the rotation %s and no address", raw, want)
	}
	started := NewService(s.Store, contacts, nil, BackendDesktop)
	started.PostEvent, started.FetchTip = s.PostEvent, s.FetchTip
	*asked = nil
	for name, again := range map[string]*Service{"the same program": s, "one started later": started} {
		if again.CutWitnessesToTell(aid, events) {
			t.Errorf("%s would tell it again", name)
		}
		again.TellWitnessesCut(t.Context(), aid, events, []string{named}, 1)
	}
	if len(*asked) != 0 {
		t.Errorf("it was told again: %v", *asked)
	}
}
