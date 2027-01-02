package witness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// manyWitnesses is an agent whose provider lists p1 to p4, with p4 as the
// default, and whose owner has a friend, f1, and a witness service, c1, as
// witness contacts. It returns each one's witness key by its host, and what
// was posted since it was last asked, as host and path.
func manyWitnesses(t *testing.T) (s *Service, root string, keys map[string]string, posted func() []string) {
	t.Helper()
	s, mc := testService(t)
	t.Cleanup(s.Stop)
	keys = map[string]string{}
	for _, host := range []string{"p1", "p2", "p3", "p4", "f1", "c1"} {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		keys[host] = iacrypto.NonTransferableAIDQB64(pub)
	}
	was := BootstrapWitnesses
	t.Cleanup(func() { BootstrapWitnesses = was })
	BootstrapWitnesses = func() (out []BootstrapWitness) {
		for _, host := range []string{"p1", "p2", "p3", "p4"} {
			out = append(out, BootstrapWitness{AID: keys[host], WitnessKey: keys[host], URL: "http://" + host + ".test", Default: host == "p4"})
		}
		return out
	}
	s.OurEntityType = func() EntityType { return EntityIndividual }
	for _, host := range []string{"f1", "c1"} {
		aid := "EContact" + host
		mc.contacts[aid] = store.ContactRecord{AID: aid, OobiURL: "http://" + host + ".test", IsWitness: true, Status: "accepted"}
		if err := s.Store.SaveContactMeta(ContactMeta{ContactAID: aid, WitnessKey: keys[host], WitnessStatus: StatusOnline,
			EntityType: "individual", IsCommercial: host == "c1"}); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var got []string
	s.PostEvent = func(_ context.Context, url string, _ []byte) (map[string]interface{}, error) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, strings.Replace(strings.TrimPrefix(url, "http://"), ".test", "", 1))
		return map[string]interface{}{}, nil
	}
	return s, mc.identity.AID, keys, func() []string {
		time.Sleep(150 * time.Millisecond) // events are posted in the background
		mu.Lock()
		defer mu.Unlock()
		out := got
		got = nil
		slices.Sort(out)
		return slices.Compact(out)
	}
}

// What an identity publishes goes to the witnesses its own key log names and to
// nobody else, whichever witnesses the provider lists or marks as its default
// today, and whichever contacts witness for its owner.
func TestWhatAnIdentityPublishesGoesOnlyToTheWitnessesItNames(t *testing.T) {
	s, root, keys, posted := manyWitnesses(t)
	for name, c := range map[string]struct {
		aid   string
		names []string
		at    map[string]string // where each is reached, by host
	}{
		"the owner's identity":             {root, []string{"p1", "p2"}, map[string]string{"p1": "", "p2": ""}},
		"one that names contacts":          {root, []string{"f1", "c1"}, map[string]string{"f1": "/api", "c1": ""}},
		"one made for a relationship":      {"EPairwiseWithBob", []string{"p2"}, map[string]string{"p2": ""}},
		"another made for a relationship":  {"EPairwiseWithCid", []string{"p3"}, map[string]string{"p3": ""}},
		"one that names no witness":        {root, nil, nil},
		"a relationship's that names none": {"EPairwiseWithDan", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var named []string
			for _, host := range c.names {
				named = append(named, keys[host])
			}
			s.KeyLogOf = keyLog(c.aid, inceptionOf(c.aid, named, len(named)))
			want := func(path string) (out []string) {
				for host, prefix := range c.at {
					out = append(out, host+prefix+path)
				}
				slices.Sort(out)
				return out
			}

			if err := s.BroadcastEvent(t.Context(), c.aid, interactionOf(c.aid, 1), "AAsig"); err != nil {
				t.Fatal(err)
			}
			if got := posted(); !slices.Equal(got, want("/witness/event")) {
				t.Errorf("the event went to %v, want %v", got, want("/witness/event"))
			}
			err := s.PublishEndpointRecord(t.Context(), c.aid, map[string]interface{}{"origin": "https://me.test"})
			if (err != nil) != (len(named) == 0) {
				t.Errorf("publishing an address answered %v, with %d witnesses named", err, len(named))
			}
			if got := posted(); !slices.Equal(got, want("/witness/endpoint")) {
				t.Errorf("the address went to %v, want %v", got, want("/witness/endpoint"))
			}
			if held, err := s.PublishTEL(t.Context(), c.aid, [][]byte{[]byte(`{"t":"iss"}`)}, named); err != nil || held != len(named) {
				t.Errorf("%d witnesses hold the registry event (%v), want %d", held, err, len(named))
			}
			if got := posted(); !slices.Equal(got, want("/witness/tel/"+c.aid)) {
				t.Errorf("the registry event went to %v, want %v", got, want("/witness/tel/"+c.aid))
			}
		})
	}
}

// A new identity is still given its witnesses from the owner's contacts and the
// provider's list.
func TestANewIdentityIsGivenItsWitnessesFromTheList(t *testing.T) {
	s, root, keys, _ := manyWitnesses(t)
	targets, err := s.enrolledWitnesses(AidKindRoot, root)
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	for _, w := range targets {
		got = append(got, w.WitnessKey)
	}
	for _, host := range []string{"f1", "c1", "p4"} {
		want = append(want, keys[host])
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("given %v, want %v", got, want)
	}
}

// While the key log cannot be read it is not known whom it names, so nothing is
// sent. Once it can be, the witnesses it names are sent what they lack.
func TestNothingIsSentWhileTheKeyLogCannotBeRead(t *testing.T) {
	s, root, keys, posted := manyWitnesses(t)
	s.KeyLogOf = func(string) ([][]byte, error) { return nil, errors.New("damaged") }
	icp, ev := inceptionOf(root, []string{keys["p1"]}, 1), interactionOf(root, 1)
	if err := s.BroadcastEvent(t.Context(), root, ev, "AAsig"); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishEndpointRecord(t.Context(), root, map[string]interface{}{"origin": "https://me.test"}); err == nil {
		t.Error("an address that was sent to nobody was reported as published")
	}
	if got := posted(); len(got) != 0 {
		t.Fatalf("sent to %v", got)
	}
	if f, _ := s.Store.GetFinalization(saidOf(ev)); f == nil || f.State == FinalizeFinalized {
		t.Fatalf("finalization %+v, want one still open", f)
	}

	s.KeyLogOf = keyLog(root, icp)
	if err := s.BroadcastEvent(t.Context(), root, ev, "AAsig"); err != nil {
		t.Fatal(err)
	}
	if got := posted(); !slices.Equal(got, []string{"p1/witness/event"}) {
		t.Fatalf("sent to %v, want the witness it names", got)
	}
}
