package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// aSourceThatGives is a random source that gives each of draws in turn, and
// then the last one again for ever. Every draw a key is made from is 32 bytes.
type aSourceThatGives struct {
	mu    sync.Mutex
	draws [][]byte
	given int
}

func (s *aSourceThatGives) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.given
	if i >= len(s.draws) {
		i = len(s.draws) - 1
	}
	s.given++
	return copy(p, s.draws[i]), nil
}

// drawingFrom has every draw a key is made from come from src for the rest of
// the test.
func drawingFrom(t *testing.T, src io.Reader) {
	t.Helper()
	prior := keyDrawSource
	keyDrawSource = src
	t.Cleanup(func() { keyDrawSource = prior })
}

func drawOf(b byte) []byte { return bytes.Repeat([]byte{b}, store.DrawnSize) }

// foundingsMadeBy records every founding the peer's engine is asked for.
func foundingsMadeBy(t *testing.T, p *ownerPeer) *[]drivers.InceptionRequest {
	t.Helper()
	var made []drivers.InceptionRequest
	engine := p.core.KeriDriver.(*driverfake.Engine)
	engine.InceptFunc = func(req drivers.InceptionRequest) (*drivers.DriverInceptionResponse, error) {
		made = append(made, req)
		return &drivers.DriverInceptionResponse{AID: "ERel" + req.Name}, nil
	}
	return &made
}

// A random source that repeats: the second contact's draw repeats the
// first's, is drawn again, and the two contacts' own identifiers differ, each
// founded on a commitment to both next keys. A source that never stops
// repeating is refused with its code after the third draw, and nothing is
// kept for that contact.
func TestARepeatedDrawIsDrawnAgainAndThenRefused(t *testing.T) {
	a := startOwnerPeer(t, "EAgentA0000000000000000000000000000000000001")
	b := startOwnerPeer(t, "EAgentB0000000000000000000000000000000000002")
	c := startOwnerPeer(t, "EAgentC0000000000000000000000000000000000003")
	d := startOwnerPeer(t, "EAgentD0000000000000000000000000000000000004")
	made := foundingsMadeBy(t, a)

	src := &aSourceThatGives{draws: [][]byte{drawOf(1), drawOf(1), drawOf(2)}}
	drawingFrom(t, src)
	for _, peer := range []*ownerPeer{b, c} {
		resp := postJSON(t, a.base+"/api/contacts", map[string]any{"oobi_url": peer.oobi(), "trusted": true})
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("add-contact: %d", resp.StatusCode)
		}
	}
	first, _ := a.core.DataStore.GetContact(b.aid)
	second, _ := a.core.DataStore.GetContact(c.aid)
	if first == nil || second == nil {
		t.Fatal("a contact was not kept")
	}
	if !bytes.Equal(first.KeyBytes, drawOf(1)) || !bytes.Equal(second.KeyBytes, drawOf(2)) {
		t.Fatalf("the repeated draw was used: %x and %x", first.KeyBytes, second.KeyBytes)
	}
	if first.RelationshipAID == "" || first.RelationshipAID == second.RelationshipAID {
		t.Fatalf("the two contacts share an identifier: %q and %q", first.RelationshipAID, second.RelationshipAID)
	}
	if len(*made) != 2 {
		t.Fatalf("%d foundings made for two contacts", len(*made))
	}
	for _, req := range *made {
		if len(req.NextKeyDigests) != 2 || req.NextThreshold != "1" {
			t.Fatalf("a contact's identifier is founded without both next keys: %+v", req)
		}
	}

	// Never anything but the first contact's bytes again.
	drawingFrom(t, &aSourceThatGives{draws: [][]byte{drawOf(1)}})
	resp := postJSON(t, a.base+"/api/contacts", map[string]any{"oobi_url": d.oobi(), "trusted": true})
	defer resp.Body.Close()
	var refused ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&refused)
	if resp.StatusCode != http.StatusServiceUnavailable || refused.Code != codeRandomSourceRepeats {
		t.Fatalf("a source that always repeats was answered %d %+v", resp.StatusCode, refused)
	}
	if got, _ := a.core.DataStore.GetContact(d.aid); got != nil && (got.RelationshipAID != "" || got.KeyBytes != nil) {
		t.Fatalf("a contact was kept with an identifier made from a repeated draw: %+v", got)
	}
	if len(*made) != 2 {
		t.Fatal("a founding was made from a repeated draw")
	}
}

// Adding a contact again keeps the identifier it was given: a second add never
// draws, so the other party's record of it stays true.
func TestAContactAddedAgainKeepsItsIdentifier(t *testing.T) {
	a := startOwnerPeer(t, "EAgentA0000000000000000000000000000000000001")
	b := startOwnerPeer(t, "EAgentB0000000000000000000000000000000000002")
	src := &aSourceThatGives{draws: [][]byte{drawOf(3), drawOf(4)}}
	drawingFrom(t, src)
	for i := 0; i < 2; i++ {
		resp := postJSON(t, a.base+"/api/contacts", map[string]any{"oobi_url": b.oobi(), "trusted": true})
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			t.Fatalf("add-contact %d: %d", i, resp.StatusCode)
		}
	}
	got, _ := a.core.DataStore.GetContact(b.aid)
	if got == nil || !bytes.Equal(got.KeyBytes, drawOf(3)) {
		t.Fatalf("the contact's key changed when it was added again: %+v", got)
	}
	if src.given != 1 {
		t.Fatalf("adding a contact again drew %d times", src.given-1)
	}
}

// No answer about a contact carries the bytes its key is made from.
func TestNoContactAnswerCarriesItsKeyBytes(t *testing.T) {
	a := startOwnerPeer(t, "EAgentA0000000000000000000000000000000000001")
	b := startOwnerPeer(t, "EAgentB0000000000000000000000000000000000002")
	drawingFrom(t, &aSourceThatGives{draws: [][]byte{drawOf(5)}})
	resp := postJSON(t, a.base+"/api/contacts", map[string]any{"oobi_url": b.oobi(), "trusted": true})
	added, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var bodies [][]byte
	bodies = append(bodies, added)
	for _, path := range []string{"/api/contacts", "/api/contacts/" + b.aid} {
		r, err := http.Get(a.base + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		bodies = append(bodies, body)
	}
	for _, body := range bodies {
		for _, spelling := range []string{"key_bytes", "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU", "0505050505050505"} {
			if bytes.Contains(body, []byte(spelling)) {
				t.Fatalf("an answer carries the contact's key bytes (%s): %s", spelling, body)
			}
		}
	}
}

// Nothing outside a test chooses where draws come from.
func TestOnlyATestReplacesTheSourceOfDraws(t *testing.T) {
	assigns := regexp.MustCompile(`\bkeyDrawSource\s*=`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(src), "\n") {
			if assigns.MatchString(line) && !strings.Contains(line, "var keyDrawSource io.Reader = rand.Reader") {
				t.Fatalf("%s assigns the source of draws: %s", f, strings.TrimSpace(line))
			}
		}
	}
}

// An add-contact request that asks for an identifier other than the one that
// signed it is refused before it is shown and before it is acted on: approving
// it would send our details to an address its signer chose for somebody else.
func TestAContactRequestForAnotherIdentifierIsRefused(t *testing.T) {
	s := &CoreServer{}
	signer := "https://asker.example/oobi/ESigner000000000000000000000000000000000001"
	other := "https://victim.example/oobi/EOther0000000000000000000000000000000000002"
	for name, ask := range map[string]map[string]string{
		"another address":    {"asker_oobi": other, "signer_oobi": signer},
		"another identifier": {"asker_oobi": signer, "asker_aid": "EOther0000000000000000000000000000000000002", "signer_oobi": signer},
		"no signer named":    {"asker_oobi": signer},
	} {
		raw, _ := json.Marshal(ask)
		ctx := AskContext{AskBytes: raw, T: 2}
		if _, err := (addContactAsk{}).Preview(s, ctx); err == nil {
			t.Errorf("%s: the request was shown", name)
		}
		if _, err := (addContactAsk{}).Execute(s, ctx, ScanDecision{Approved: true}); err == nil {
			t.Errorf("%s: the request was acted on", name)
		}
	}
}

// The plug-in point gives a signer, never a seed, and the signer signs one
// message that is not a key event, and nothing more.
func TestThePlugInPointGivesAOneUseSignerAndNoSeed(t *testing.T) {
	o := &oneUseSigner{seed: bytes.Repeat([]byte{8}, 32)}
	pub := heldKeyOf(bytes.Repeat([]byte{8}, 32)).PublicKey()
	if _, err := o.SignString(`{"v":"KERI10JSON000000_","t":"rot","d":"E","i":"E","s":"1"}`); err == nil {
		t.Fatal("the one-use signer signed a key event")
	}
	sig, err := o.SignString("a request")
	if err != nil {
		t.Fatal(err)
	}
	verkey, err := login.DecodeVerkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := login.VerifyString("a request", sig, verkey); err != nil || !ok {
		t.Fatalf("the signature does not verify: %v", err)
	}
	if _, err := o.SignString("another request"); err == nil {
		t.Fatal("the one-use signer signed twice")
	}
	if o.seed != nil {
		t.Fatal("the seed was kept after the one use")
	}
}

// A draw refused for a repeat matches the repeat, and nothing else does.
func TestARefusedDrawSaysWhy(t *testing.T) {
	err := &errDraw{Code: codeRandomSourceRepeats}
	if !errors.Is(err, errRandomSourceRepeats) || errors.Is(&errDraw{Code: codeNoRandomBytes}, errRandomSourceRepeats) {
		t.Fatal("a refused draw does not say which it is")
	}
}
