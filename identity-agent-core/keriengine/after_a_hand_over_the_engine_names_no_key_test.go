package keriengine

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
)

// After a hand-over the identity's keys are its owners', and no one of them
// signs for it alone. The engine's own record of the identity's key, set as
// each event is added (place) and again when the log is reloaded
// (ReloadIdentity), then names none: never an owner's key, and never the
// first key listed, whatever key the caller reloading it says it holds.
// Fails with either site reading the first key listed.
func TestAfterAHandOverTheEnginesRecordNamesNoOwnersKey(t *testing.T) {
	e := New()
	e.SetEventSignature(testEventSignature)
	m0, m1 := machineKey(t), machineKey(t)
	a, aNext, b, bNext := appKey(t), appKey(t), appKey(t), appKey(t)
	p, err := e.Prepare(PrepareRequest{Ilk: "icp", Keys: []string{pubOf(t, m0)}, Kt: one, Next: []string{digestOf(t, m1)}, Nt: one})
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.Commit("", p.Raw, []string{signAt(t, m0, p.Raw, 0, 0)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	aid := res.AID
	raws := [][]byte{p.Raw}
	sigs := [][]string{{signAt(t, m0, p.Raw, 0, 0)}}

	// The owners' shape: the machine's key signs alone, each owner's key is
	// listed with no weight, and the next keys are the owners' alone.
	p, err = e.Prepare(PrepareRequest{Name: aid, Ilk: "rot", Keys: []string{pubOf(t, m1), pubOf(t, a), pubOf(t, b)},
		Kt: json.RawMessage(`["1","0","0"]`), Next: []string{digestOf(t, aNext), digestOf(t, bNext)}, Nt: json.RawMessage(`"2"`),
		After: &Place{SN: 0, SAID: aid}})
	if err != nil {
		t.Fatal(err)
	}
	s1 := []string{signAt(t, m1, p.Raw, 0, 0)}
	if _, err := e.Commit(aid, p.Raw, s1, nil); err != nil {
		t.Fatalf("the owners' shape: %v", err)
	}
	ev1, _ := keri.ParseEvent(p.Raw)
	raws, sigs = append(raws, p.Raw), append(sigs, s1)
	if got := e.recordedKey(t, aid); got != pubOf(t, m1) {
		t.Fatalf("in the owners' shape the engine records %q, want the machine's key", got)
	}

	// The hand-over: the owners' next keys, both needed, and no machine key.
	p, err = e.Prepare(PrepareRequest{Name: aid, Ilk: "rot", Keys: []string{pubOf(t, aNext), pubOf(t, bNext)},
		Kt: json.RawMessage(`"2"`), Next: []string{digestOf(t, appKey(t)), digestOf(t, appKey(t))}, Nt: json.RawMessage(`"2"`),
		After: &Place{SN: 1, SAID: ev1.SAID}})
	if err != nil {
		t.Fatal(err)
	}
	s2 := []string{signAt(t, aNext, p.Raw, 0, 0), signAt(t, bNext, p.Raw, 1, 1)}
	if _, err := e.Commit(aid, p.Raw, s2, nil); err != nil {
		t.Fatalf("the hand-over: %v", err)
	}
	ev2, _ := keri.ParseEvent(p.Raw)
	raws, sigs = append(raws, p.Raw), append(sigs, s2)
	if got := e.recordedKey(t, aid); got != "" {
		t.Fatalf("after the hand-over the engine records %q as the identity's key, want none", got)
	}

	// Reloaded from the stored log, by a caller that says it holds the first
	// owner's key.
	req := &drivers.DriverReloadIdentityRequest{AID: aid, PublicKey: pubOf(t, aNext), SequenceNumber: 2, LastSAID: ev2.SAID}
	for i, raw := range raws {
		var ked map[string]interface{}
		if err := json.Unmarshal(raw, &ked); err != nil {
			t.Fatal(err)
		}
		req.KEL = append(req.KEL, ked)
		req.RawEventsB64 = append(req.RawEventsB64, base64.StdEncoding.EncodeToString(raw))
		req.Signatures = append(req.Signatures, sigs[i])
	}
	r := New()
	r.SetEventSignature(testEventSignature)
	if _, err := r.ReloadIdentity(req); err != nil {
		t.Fatalf("the reload: %v", err)
	}
	if got := r.recordedKey(t, aid); got != "" {
		t.Fatalf("reloaded after the hand-over, the engine records %q as the identity's key, want none", got)
	}
}

// recordedKey is the key the engine's own record names for aid.
func (e *Engine) recordedKey(t *testing.T, aid string) string {
	t.Helper()
	e.state.mu.RLock()
	defer e.state.mu.RUnlock()
	for _, id := range e.state.identities {
		if id.AID == aid {
			return id.PublicKey
		}
	}
	t.Fatalf("the engine holds no record of %s", aid)
	return ""
}
