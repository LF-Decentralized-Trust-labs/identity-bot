package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/endpoint"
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
	setFor(t, keyDrawSource, src)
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

// Nothing outside a test chooses where draws come from: they come from
// crypto/rand, never from another package called rand.
func TestOnlyATestReplacesTheSourceOfDraws(t *testing.T) {
	const made = "var keyDrawSource = settingOf[io.Reader](rand.Reader)"
	named := regexp.MustCompile(`\bkeyDrawSource\b`)
	read := regexp.MustCompile(`\bkeyDrawSource\.get\(\)`)
	declared := false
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
			code, _, _ := strings.Cut(line, "//")
			if strings.TrimSpace(code) == made {
				declared = true
				if !randIsCryptoRand(t, f) {
					t.Fatalf("%s makes the source of draws from a rand that is not crypto/rand", f)
				}
			} else if named.MatchString(read.ReplaceAllString(code, "")) {
				t.Fatalf("%s does more with the source of draws than read it: %s", f, strings.TrimSpace(line))
			}
		}
	}
	if !declared {
		t.Fatalf("no file declares the source of draws as %s", made)
	}
}

// randIsCryptoRand is whether the name rand in file is the package
// crypto/rand. No two packages can have one name in a file, so finding it
// imported by that name is enough.
func randIsCryptoRand(t *testing.T, file string) bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range f.Imports {
		if i.Path.Value == `"crypto/rand"` && (i.Name == nil || i.Name.Name == "rand") {
			return true
		}
	}
	return false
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

// Through the scan routes: an add-contact request signed by one identifier,
// asking about an address other than the one its signature was checked
// against, is refused before it is shown and before anything is kept, even
// where that address names the same identifier. The same request asking about
// its own address is shown and kept as exactly the identifier that signed.
func TestAContactRequestIsKeptOnlyAsTheIdentifierThatSignedIt(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	asker, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	r := chi.NewRouter()
	r.Get("/public/oobi/{aid}", asker.handleOobiServe)
	serving := httptest.NewServer(r)
	t.Cleanup(serving.Close)
	elsewhere := httptest.NewServer(r) // another address, serving what it chooses
	t.Cleanup(elsewhere.Close)
	id, _ := asker.DataStore.GetIdentity()
	seed, err := asker.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	signerOOBI := serving.URL + "/public/oobi/" + id.AID
	signed := func(askerOOBI string) []byte {
		ask, _ := json.Marshal(map[string]any{"v": "ASK1", "t": 2, "asker_oobi": askerOOBI,
			"signer_oobi": signerOOBI, "asker_alias": "Asker"})
		out, err := signAsk(ask, seed)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	scanner := agentWithIdentityDerivedFrom(t, bytes.Repeat([]byte{0x44}, 64))
	scanner.EndpointService = endpoint.New(nil, 0)
	// The scanner's owner has recorded somebody else at the signer's host, so
	// the signer's key can be read from this computer's loopback, as from any
	// address on the open internet. Both addresses are reachable: the refusal
	// below is the request's, not the network's.
	if err := scanner.DataStore.SaveContact(store.ContactRecord{AID: "EAnotherPersonAtThatHost",
		OobiURL: serving.URL + "/public/oobi/EAnotherPersonAtThatHost", Status: "accepted",
		ContactSource: "owner_added", ContactCategory: "general"}); err != nil {
		t.Fatal(err)
	}
	scan := func(path string, body map[string]any, h http.HandlerFunc) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)))
		return rec
	}

	other := signed(elsewhere.URL + "/public/oobi/" + id.AID)
	if rec := scan("/api/scan/decode", map[string]any{"url": serveAsk(t, other)}, scanner.handleScanDecode); rec.Code == http.StatusOK {
		t.Fatalf("a request about another address was shown: %s", rec.Body.String())
	}
	if rec := scan("/api/scan/execute", map[string]any{"url": serveAsk(t, other), "approved": true,
		"ask_digest": askDigest(other)}, scanner.handleScanExecute); rec.Code == http.StatusOK {
		t.Fatalf("a request about another address was acted on: %s", rec.Body.String())
	}
	if c, _ := scanner.DataStore.GetContact(id.AID); c != nil {
		t.Fatalf("a refused request kept a contact: %+v", c)
	}

	own := signed(signerOOBI)
	rec := scan("/api/scan/execute", map[string]any{"url": serveAsk(t, own), "approved": true,
		"ask_digest": askDigest(own)}, scanner.handleScanExecute)
	if rec.Code != http.StatusOK {
		t.Fatalf("the signer's own request was refused: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if c, _ := scanner.DataStore.GetContact(id.AID); c == nil || !strings.Contains(rec.Body.String(), id.AID) {
		t.Fatalf("the signer was not kept as the contact: %v", out)
	}
}

// Through the plug-in point on a running core: the identifier MintPairwise
// makes is published with its key, and the signer it hands out signs one
// message as that key, refuses a key event, and signs nothing more.
func TestMintPairwiseHandsOutASignerForItsIdentifier(t *testing.T) {
	s := adoptingOwner(t)
	aid, oobi, signer, err := s.MintPairwise("an-add-on")
	if err != nil {
		t.Fatal(err)
	}
	if aid == "" || !strings.HasSuffix(oobi, aid) {
		t.Fatalf("minted %q at %q", aid, oobi)
	}
	if _, isSeed := any(signer).(interface{ Seed() []byte }); isSeed {
		t.Fatal("the signer hands out its seed")
	}
	if _, err := signer.SignString(`{"v":"KERI10JSON000000_","t":"ixn","d":"E","i":"` + aid + `","s":"1"}`); err == nil {
		t.Fatal("the signer signed a key event")
	}
	sig, err := signer.SignString("a request")
	if err != nil {
		t.Fatal(err)
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		t.Fatalf("the identifier's founding was not kept: %v", err)
	}
	verkey, err := login.DecodeVerkey(events[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := login.VerifyString("a request", sig, verkey); err != nil || !ok {
		t.Fatalf("the signature is not the identifier's: %v", err)
	}
	if _, err := signer.SignString("another request"); err == nil {
		t.Fatal("the signer signed twice")
	}
}
