package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/internal/boundedread"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
	"identity-agent-core/witness"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
)

// An Identity Agent's witness, behind its real routes, hands a reader the
// signed events it kept as evidence beside the log it holds, and the readers
// that ask a witness judge them. Nothing here stands in for the witness.

// postsTo posts an event to a witness as any sender does and answers the status.
func postsTo(t *testing.T, base, aid string, raw []byte, sigs ...string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"aid": aid,
		"event_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signatures": sigs})
	res, err := http.Post(base+"/api/witness/event", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

// served is GET /witness/kel/{aid} as a verifier holding inception reads it.
func served(t *testing.T, base, aid string, inception []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/api/witness/kel/"+aid, nil)
	if inception != nil {
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString(inception))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b
}

func conflictingIn(t *testing.T, body []byte) []map[string]interface{} {
	t.Helper()
	var out struct {
		Conflicting []map[string]interface{} `json:"conflicting"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out.Conflicting
}

// interactionAt1 is an interaction of c's at place 1 with the given anchor,
// signed by the key its inception names.
func (c *rotatingController) interactionAt1(t *testing.T, seal string) ([]byte, string) {
	t.Helper()
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: c.aid, PriorSAID: c.icpSAID, SN: 1,
		Data: []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"d":%q}`, seal))}})
	if err != nil {
		t.Fatal(err)
	}
	return raw, sign(t, c.signers[0], raw)
}

func presentedRecord(raw []byte, sig string) map[string]interface{} {
	return map[string]interface{}{"event_json": string(raw),
		"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signature": sig}
}

// The same document the hosted watcher is tested against: sent the fixture's
// submissions, the witness serves the fixture's conflicting events.
func TestAWitnessServesTheKeptEventsAsTheContractSays(t *testing.T) {
	contract, err := witnessproto.ReadKelLogContract()
	if err != nil {
		t.Fatal(err)
	}
	_, _, srv, peer := aRoutedWitness(t)
	peer.willWitnessFor(t, contract.AID)
	var inception []byte
	for i, sub := range contract.Submissions {
		raw, _ := base64.StdEncoding.DecodeString(sub.EventB64)
		if i == 0 {
			inception = raw
		}
		want := http.StatusOK
		if i == len(contract.Submissions)-1 {
			want = http.StatusConflict
		}
		if got := postsTo(t, srv.URL, sub.AID, raw, sub.CesrSignatures...); got != want {
			t.Fatalf("submission %d was answered %d, want %d", i, got, want)
		}
	}
	code, body := served(t, srv.URL, contract.AID, inception)
	if code != http.StatusOK {
		t.Fatalf("the read was answered %d", code)
	}
	if got := conflictingIn(t, body); !reflect.DeepEqual(got, contract.Served.Conflicting) {
		t.Fatalf("the kept event was not served as the contract says:\n got %v\nwant %v", got, contract.Served.Conflicting)
	}
	// Whoever may not read the log is told nothing about it.
	if code, body := served(t, srv.URL, contract.AID, nil); code != http.StatusNotFound || bytes.Contains(body, []byte("conflicting")) {
		t.Fatalf("a stranger was answered %d %s", code, body)
	}
}

func TestAClaimIsRefusedOnAnEventItsWitnessKept(t *testing.T) {
	bob, c := witnessedController(t)
	base := servedThroughTheRealRouter(t, bob)
	pointTheBootstrapPoolAt(t, bob.witnessKey, base)
	first, firstSig := c.interactionAt1(t, "one")
	if code := postsTo(t, base, c.aid, first, firstSig); code != http.StatusOK {
		t.Fatalf("the first event was answered %d", code)
	}
	claim := append(presentedInception(t, c), presentedRecord(first, firstSig))
	if got := agentWithNoIdentity(t).askTheWitnesses(c.aid, claim); got.Contradicted || got.Asked != 1 {
		t.Fatalf("the log was contradicted before there was a second event: %+v", got)
	}
	second, secondSig := c.interactionAt1(t, "two")
	if code := postsTo(t, base, c.aid, second, secondSig); code != http.StatusConflict {
		t.Fatalf("the second event was answered %d", code)
	}
	got := agentWithNoIdentity(t).askTheWitnesses(c.aid, claim)
	if !got.Contradicted || !strings.Contains(got.Why, "conflicting") {
		t.Fatalf("the claim was not refused on the event its witness kept: %+v", got)
	}
}

// A witness's copy carries each event's fields beside its bytes, so the copy of
// a log a claim may present can be larger than a claim. It is read all the
// same, and what was kept with it is judged.
func TestAClaimIsRefusedOnAKeptEventServedWithALongLog(t *testing.T) {
	bob, c := witnessedController(t)
	base := servedThroughTheRealRouter(t, bob)
	pointTheBootstrapPoolAt(t, bob.witnessKey, base)
	claim := presentedInception(t, c)
	prior := c.icpSAID
	for sn := 1; sn <= 4; sn++ {
		raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: c.aid, PriorSAID: prior, SN: sn,
			Data: []json.RawMessage{json.RawMessage(`{"d":"` + strings.Repeat("x", 150<<10) + `"}`)}})
		if err != nil {
			t.Fatal(err)
		}
		sig := sign(t, c.signers[0], raw)
		if code := postsTo(t, base, c.aid, raw, sig); code != http.StatusOK {
			t.Fatalf("event %d was answered %d", sn, code)
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		prior = ev.SAID
		claim = append(claim, presentedRecord(raw, sig))
	}
	rival, rivalSig := c.interactionAt1(t, "two")
	if code := postsTo(t, base, c.aid, rival, rivalSig); code != http.StatusConflict {
		t.Fatalf("the second event was answered %d", code)
	}
	if _, body := served(t, base, c.aid, c.icpRaw); int64(len(body)) <= boundedread.Document {
		t.Fatalf("the copy is only %d bytes, so this shows nothing", len(body))
	}
	if got := agentWithNoIdentity(t).askTheWitnesses(c.aid, claim); !got.Contradicted {
		t.Fatalf("the claim was not refused on the event its witness kept: %+v", got)
	}
}

// A recovery rotation settles the place: what was kept against the
// interaction it replaced is not served, and the recovered log is confirmed.
func TestAnHonestRecoveryIsNotReportedForWhatWasKeptBeforeIt(t *testing.T) {
	bob, c := witnessedController(t)
	base := servedThroughTheRealRouter(t, bob)
	pointTheBootstrapPoolAt(t, bob.witnessKey, base)
	for i, seal := range []string{"one", "two"} {
		raw, sig := c.interactionAt1(t, seal)
		if code, want := postsTo(t, base, c.aid, raw, sig), []int{http.StatusOK, http.StatusConflict}[i]; code != want {
			t.Fatalf("interaction %q was answered %d", seal, code)
		}
	}
	if _, body := served(t, base, c.aid, c.icpRaw); len(conflictingIn(t, body)) != 1 {
		t.Fatalf("the kept event was not served before the recovery: %s", body)
	}

	p1, _ := c.signers[1].PublicKey()
	p2, _ := c.signers[2].PublicKey()
	next, err := keri.NextDigest(p2)
	if err != nil {
		t.Fatal(err)
	}
	toad := 1
	rot, err := keri.BuildRotation(keri.RotationInput{Prefix: c.aid, PriorSAID: c.icpSAID, SN: 1,
		Keys: []string{p1}, NextDigests: []string{next}, PriorWitnesses: []string{bob.witnessKey}, Toad: &toad})
	if err != nil {
		t.Fatal(err)
	}
	rotSig := sign(t, c.signers[1], rot)
	if code := postsTo(t, base, c.aid, rot, rotSig); code != http.StatusOK {
		t.Fatalf("the recovery rotation was answered %d", code)
	}
	if _, body := served(t, base, c.aid, c.icpRaw); len(conflictingIn(t, body)) != 0 {
		t.Fatalf("an event the recovery settled is still served: %s", body)
	}
	claim := append(presentedInception(t, c), presentedRecord(rot, rotSig))
	if got := agentWithNoIdentity(t).askTheWitnesses(c.aid, claim); got.Contradicted || !got.Corroborated() {
		t.Fatalf("an honest recovery was not confirmed: %+v", got)
	}
}

// However many events an identity signs at one place, and however large, the
// answer carries a few, always at least one, and stays readable.
func TestTheKeptEventsServedAreBounded(t *testing.T) {
	for name, tc := range map[string]struct{ events, size int }{
		"many":  {12, 10},
		"large": {8, 150 << 10},
	} {
		t.Run(name, func(t *testing.T) {
			bob, c := witnessedController(t)
			base := servedThroughTheRealRouter(t, bob)
			first, firstSig := c.interactionAt1(t, "first")
			if code := postsTo(t, base, c.aid, first, firstSig); code != http.StatusOK {
				t.Fatalf("the first event was answered %d", code)
			}
			for i := 0; i < tc.events; i++ {
				raw, sig := c.interactionAt1(t, fmt.Sprintf("%d%s", i, strings.Repeat("x", tc.size)))
				if code := postsTo(t, base, c.aid, raw, sig); code != http.StatusConflict {
					t.Fatalf("event %d was answered %d", i, code)
				}
			}
			_, body := served(t, base, c.aid, c.icpRaw)
			if n := len(conflictingIn(t, body)); n < 1 || n > 8 || n >= tc.events {
				t.Errorf("%d of %d kept events were served", n, tc.events)
			}
			if int64(len(body)) > boundedread.Document {
				t.Errorf("the answer is %d bytes, more than a reader takes", len(body))
			}
		})
	}
}

// A restore reads the witnesses with the log its backup holds, which here ends
// before the place the witness kept a second event at. It is refused all the
// same, with both events, and writes nothing.
func TestARestoreIsRefusedOnAnEventAWitnessKeptPastTheBackup(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	aid := person.thisIdentityAgentsIdentifier()

	twin := aCoreThatHoldsItsKey(t)
	root, _ := secureenclave.LoadRootSeed(person.DataDir)
	if err := seedwraptest.ThisMachinesOwnSeedIs(twin.DataDir, root); err != nil {
		t.Fatal(err)
	}
	id, _ := person.DataStore.GetIdentity()
	_ = store.RecordAFixtureIdentity(twin.DataStore, *id)
	founding, _ := person.DataStore.GetEvents(aid)
	_ = twin.DataStore.SaveEvent(founding[0])
	if err := twin.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	raw, sig := interacts(t, person, "one history")
	if err := bob.takes(t, aid, raw, sig); err != nil {
		t.Fatal(err)
	}
	raw, sig = interacts(t, twin, "another history")
	if code := postsTo(t, bob.base, aid, raw, sig); code != http.StatusConflict {
		t.Fatalf("the second event was answered %d", code)
	}

	restored := aFreshPersonsDevice(t)
	pointThePoolAt(t, map[*peerAgent]string{bob: frontOf(t, bob).url})
	w := restoreThrough(t, restored, archive, sealTestMnemonic)
	var body struct {
		Duplicity recovery.Duplicity `json:"duplicity"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusConflict || body.Duplicity.At != 1 || body.Duplicity.Held == "" ||
		body.Duplicity.Rival != string(raw) || body.Duplicity.Held == body.Duplicity.Rival {
		t.Fatalf("the restore was not refused with both events: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
}
