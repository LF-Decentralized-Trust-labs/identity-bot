package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// An identity founded with one key and an owner seal at its inception keeps
// its owner through every rotation this Identity Agent makes of it: each
// rotation names the owners in force again (ADR-087 Amendment 6, rule 7),
// so the identity is never left owned by nobody.
func TestAnOwnedIdentityWithOneKeyKeepsItsOwnerWhenItRotates(t *testing.T) {
	aMachineThatMayFound(t)
	dir := t.TempDir()
	ds, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Skipf("data store unavailable: %v", err)
	}
	s := &CoreServer{kind: devicekind.PersonsDevice, localOwnerSecret: testOwnerSecret, DataDir: dir, DataStore: ds, EventHub: NewEventHub(),
		KeriDriver: keriengine.New()}
	endsItsBackgroundWork(t, s)
	s.engineSigns()
	root, err := seedwraptest.AStartedMachinesSeed(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := func(gen int) string {
		seed, err := backup.DerivePairwiseSeed(root, 0, gen)
		if err != nil {
			t.Fatal(err)
		}
		return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	post := func(h http.HandlerFunc, path string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		h(rec, ownerRequest(http.MethodPost, path, strings.NewReader(string(b)), s))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	owner := aPairwiseIdentityFrom(t, 91).aid
	code, out := post(s.handleInception, "/api/inception", map[string]any{"public_key": key(0), "next_public_key": key(1), "owner_aid": owner})
	if code != http.StatusCreated {
		t.Fatalf("founding: %d %v", code, out)
	}
	aid := out["aid"].(string)
	owners := func() []string {
		kel, err := s.KeriDriver.GetKel(aid)
		if err != nil {
			t.Fatal(err)
		}
		got, err := drivers.OwnersFromKEL(kel.KEL)
		if err != nil {
			t.Fatalf("the owners cannot be read: %v", err)
		}
		return got
	}
	if got := owners(); len(got) != 1 || got[0] != owner {
		t.Fatalf("the founding names %v, want %s", got, owner)
	}
	for gen := 1; gen <= 2; gen++ {
		code, out = post(s.handleRotation, "/api/rotation",
			map[string]any{"name": aid, "new_public_key": key(gen), "new_next_public_key": key(gen + 1)})
		if code != http.StatusOK {
			t.Fatalf("rotation to generation %d: %d %v", gen, code, out)
		}
		if got := owners(); len(got) != 1 || got[0] != owner {
			t.Fatalf("after rotation %d the identity is owned by %v, want %s", gen, got, owner)
		}
	}

	// A rotation that names no owner, from whatever route, is not added.
	events, _ := ds.GetEvents(aid)
	tipRaw, _ := base64.StdEncoding.DecodeString(events[len(events)-1].RawBytesB64)
	tip, _ := keri.ParseEvent(tipRaw)
	d, _ := keri.NextDigest(key(4))
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: aid, Keys: []string{key(3)}, PriorSAID: tip.SAID,
		SN: int(tip.SN) + 1, NextDigests: []string{d}, Isith: json.RawMessage(`"1"`), Nsith: json.RawMessage(`"1"`)})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := keri.ParseEvent(raw)
	if err := s.refuseARotationThatDropsEveryOwner(raw, ev); err == nil || !strings.Contains(err.Error(), "owned by nobody") {
		t.Fatalf("a rotation naming no owner of an owned identity was not refused: %v", err)
	}
	seal, _ := drivers.OwnerSeal(owner)
	raw, err = keri.BuildRotation(keri.RotationInput{Prefix: aid, Keys: []string{key(3)}, PriorSAID: tip.SAID,
		SN: int(tip.SN) + 1, NextDigests: []string{d}, Isith: json.RawMessage(`"1"`), Nsith: json.RawMessage(`"1"`),
		Data: []json.RawMessage{seal}})
	if err != nil {
		t.Fatal(err)
	}
	ev, _ = keri.ParseEvent(raw)
	if err := s.refuseARotationThatDropsEveryOwner(raw, ev); err != nil {
		t.Fatalf("a rotation naming the owner again was refused: %v", err)
	}
}
