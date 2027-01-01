package server

import (
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/keriengine"
)

// anEngineReadFrom is an engine that counts how often a whole log is asked for.
type anEngineReadFrom struct {
	*keriengine.Engine
	reads  atomic.Int32
	broken bool
}

func (e *anEngineReadFrom) GetKel(name string) (*drivers.DriverKelResponse, error) {
	e.reads.Add(1)
	if e.broken {
		return nil, errors.New("unreadable")
	}
	return e.Engine.GetKel(name)
}

func TestTheOwnersAreReadAgainOnlyOnceTheLogHasGrown(t *testing.T) {
	var seeds [][]byte
	var keys []string
	for _, b := range []byte{1, 60, 120} {
		seed, key := signingPair(t, b)
		seeds, keys = append(seeds, seed), append(keys, key)
	}
	e := &anEngineReadFrom{Engine: keriengine.New()}
	signsWithSeeds(e, seeds...)
	const first, next = "EIhLpLUn_hMTqKsHknErVzsYjiqLbrSmlycyydw4dsQ4", "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
	founded, err := e.CreateOwnedInception(keys[0], keys[1], "root", first)
	if err != nil {
		t.Fatal(err)
	}
	s := &CoreServer{KeriDriver: e}
	names := func(want string, reads int32) {
		t.Helper()
		for range 3 {
			got, err := s.ownersOfOwnIdentity(founded.AID)
			if err != nil || !slices.Equal(got, []string{want}) {
				t.Fatalf("owners %v %v, want %s", got, err, want)
			}
			got[0] = "changed by whoever asked"
		}
		if n := e.reads.Load(); n != reads {
			t.Fatalf("the log was read %d times, want %d", n, reads)
		}
	}
	names(first, 1)
	if _, err := e.Interact(founded.AID, []interface{}{map[string]string{"i": "x", "s": "0", "d": "x"}}); err != nil {
		t.Fatal(err)
	}
	names(first, 2)
	if _, err := e.RotateAidWithAnchor(founded.AID, keys[1], keys[2],
		[]interface{}{map[string]string{"i": next, "s": "0", "d": next}}); err != nil {
		t.Fatal(err)
	}
	names(next, 3)
	// What is remembered is one identity's, and speaks for no other.
	e.broken = true
	if got, err := s.ownersOfOwnIdentity("EANOTHER"); err == nil {
		t.Fatalf("another identity's owners were named: %v", got)
	}
}

// A log restored without the bytes it was published as is read each time.
func TestTheOwnersOfALogThatWasNotCheckedAreReadEachTime(t *testing.T) {
	e := &anEngineReadFrom{Engine: keriengine.New()}
	seed, key := signingPair(t, 1)
	_, nextKey := signingPair(t, 60)
	signsWithSeeds(e, seed)
	made, err := e.CreateInceptionNamed(key, nextKey, "root")
	if err != nil {
		t.Fatal(err)
	}
	kel, err := e.GetKel("root")
	if err != nil {
		t.Fatal(err)
	}
	again := &anEngineReadFrom{Engine: keriengine.New()}
	if _, err := again.ReloadIdentity(&drivers.DriverReloadIdentityRequest{Name: made.AID, AID: made.AID, KEL: kel.KEL,
		PublicKey: key, LastSAID: kel.KEL[0]["d"].(string)}); err != nil {
		t.Fatal(err)
	}
	s := &CoreServer{KeriDriver: again}
	for range 3 {
		if _, err := s.ownersOfOwnIdentity(made.AID); err != nil {
			t.Fatal(err)
		}
	}
	if n := again.reads.Load(); n != 3 {
		t.Fatalf("the log was read %d times of 3", n)
	}
}

// What was read from a log that was not checked is not given for the checked one
// restored in its place, though both end in the same event.
func TestTheOwnersAreReadAgainOnceTheLogIsRestored(t *testing.T) {
	var seeds [][]byte
	var keys []string
	for _, b := range []byte{1, 60, 120} {
		seed, key := signingPair(t, b)
		seeds, keys = append(seeds, seed), append(keys, key)
	}
	made := keriengine.New()
	signsWithSeeds(made, seeds...)
	const first, next = "EIhLpLUn_hMTqKsHknErVzsYjiqLbrSmlycyydw4dsQ4", "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao"
	founded, err := made.CreateOwnedInception(keys[0], keys[1], "root", first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := made.RotateAidWithAnchor(founded.AID, keys[1], keys[2],
		[]interface{}{map[string]string{"i": next, "s": "0", "d": next}}); err != nil {
		t.Fatal(err)
	}
	if _, err := made.Interact(founded.AID, []interface{}{map[string]string{"i": "x", "s": "0", "d": "x"}}); err != nil {
		t.Fatal(err)
	}
	published, err := made.GetKel(founded.AID)
	if err != nil {
		t.Fatal(err)
	}
	// The same log, stored without what its rotation says of the owner.
	stored := slices.Clone(published.KEL)
	stored[1] = maps.Clone(stored[1])
	stored[1]["a"] = []interface{}{}

	e := keriengine.New()
	s := &CoreServer{KeriDriver: e}
	restore := func(kel []map[string]interface{}, bytes bool) {
		t.Helper()
		req := &drivers.DriverReloadIdentityRequest{Name: founded.AID, AID: founded.AID, KEL: kel, PublicKey: keys[2],
			LastSAID: kel[2]["d"].(string), SequenceNumber: 2}
		if bytes {
			req.RawEventsB64, req.Signatures = published.RawEventsB64, published.Signatures
		}
		if _, err := e.ReloadIdentity(req); err != nil {
			t.Fatal(err)
		}
		if _, checked := e.TipOf(founded.AID); checked != bytes {
			t.Fatalf("checked is %v, want %v", checked, bytes)
		}
	}
	restore(stored, false)
	before, err := s.ownersOfOwnIdentity(founded.AID)
	if err != nil || slices.Equal(before, []string{next}) {
		t.Fatalf("the first log names %v %v, so this proves nothing", before, err)
	}
	restore(published.KEL, true)
	for range 2 {
		if got, err := s.ownersOfOwnIdentity(founded.AID); err != nil || !slices.Equal(got, []string{next}) {
			t.Fatalf("owners %v %v, want %s", got, err, next)
		}
	}
}

// anEngineRestoredMeanwhile restores its log while a whole log is asked for.
type anEngineRestoredMeanwhile struct {
	*keriengine.Engine
	meanwhile func()
}

func (e *anEngineRestoredMeanwhile) GetKel(name string) (*drivers.DriverKelResponse, error) {
	kel, err := e.Engine.GetKel(name)
	if e.meanwhile != nil {
		e.meanwhile()
	}
	return kel, err
}

func TestTheOwnersOfALogRestoredWhileItIsReadAreNotKept(t *testing.T) {
	e := &anEngineRestoredMeanwhile{Engine: keriengine.New()}
	seed, key := signingPair(t, 1)
	_, nextKey := signingPair(t, 60)
	signsWithSeeds(e, seed)
	made, err := e.CreateInceptionNamed(key, nextKey, "root")
	if err != nil {
		t.Fatal(err)
	}
	kel, err := e.Engine.GetKel(made.AID)
	if err != nil {
		t.Fatal(err)
	}
	s := &CoreServer{KeriDriver: e}
	e.meanwhile = func() {
		if _, err := e.ReloadIdentity(&drivers.DriverReloadIdentityRequest{Name: made.AID, AID: made.AID, KEL: kel.KEL,
			RawEventsB64: kel.RawEventsB64, Signatures: kel.Signatures, PublicKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ownersOfOwnIdentity(made.AID); err != nil {
		t.Fatal(err)
	}
	if s.ownersRead.last.Load() != nil {
		t.Fatal("kept, though the log was restored while it was read")
	}
	e.meanwhile = nil
	if _, err := s.ownersOfOwnIdentity(made.AID); err != nil {
		t.Fatal(err)
	}
	if s.ownersRead.last.Load() == nil {
		t.Fatal("not kept, though nothing happened meanwhile")
	}
}
