package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/witness"
)

// An identity whose witness holds 1,500 events is restored from a backup made at
// its founding: the restore reads the whole log from the witness and rotates
// from its newest event, however long the log has become.
func TestARestoreReadsALogOfManyEventsFromItsWitness(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	aid := person.thisIdentityAgentsIdentifier()

	const n = 1500
	last := holdsInteractionsUpTo(t, bob, aid, n)
	served, err := bob.svc.GetKelReplica(aid)
	if err != nil || len(served) != n {
		t.Fatalf("the witness holds %d events: %v", len(served), err)
	}
	if b, _ := json.Marshal(served); int64(len(b)) <= boundedread.Document {
		t.Fatalf("the log is served in %d bytes, no more than any other answer may be, so this shows nothing", len(b))
	}

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("an identity with a long log was not restored: %d %s", w.Code, w.Body)
	}
	events, _ := restored.DataStore.GetEvents(aid)
	if len(events) != n+1 || events[n].EventType != "rot" || witnessDigest(events[n-1]) != last {
		t.Fatalf("restored %d events, the last a %s; want the %d witnessed and a rotation", len(events), events[len(events)-1].EventType, n)
	}
}

// A restore that could not read a witness's copy says why.
func TestARestoreSaysWhyAWitnessesCopyWasNotRead(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	archive := aPersonsArchive(t, person)
	aid := person.thisIdentityAgentsIdentifier()
	holdsInteractionsUpTo(t, bob, aid, 3)
	behind, err := url.Parse(frontOf(t, bob).url)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(behind)
	over := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/witness/kel/"+aid) {
			_, _ = w.Write([]byte(`{"pad":"` + strings.Repeat("a", int(boundedread.OOBI)) + `"}`))
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(over.Close)

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, over.URL)
	w := restoreThrough(t, restored, archive, sealTestMnemonic)
	if !strings.Contains(w.Body.String(), "its copy was not read: ") || !strings.Contains(w.Body.String(), boundedread.ErrTooLarge.Error()) {
		t.Fatalf("the restore does not say why the copy was not read: %d %s", w.Code, w.Body)
	}
}

// holdsInteractionsUpTo gives the witness signed interactions of the person's
// identity (sealTestMnemonic), each with its receipt, after the founding it
// holds, until it holds n events. It returns the newest one's digest.
func holdsInteractionsUpTo(t *testing.T, w *peerAgent, aid string, n int) string {
	t.Helper()
	root, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := backup.DerivePairwiseSeed(root, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	prior := aid
	for sn := 1; sn < n; sn++ {
		raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: aid, PriorSAID: prior, SN: sn,
			Data: []json.RawMessage{json.RawMessage(`{"d":"` + aid + `"}`)}})
		if err != nil {
			t.Fatal(err)
		}
		ev, _ := keri.ParseEvent(raw)
		sig, err := signEventBytes(raw, seed)
		if err != nil {
			t.Fatal(err)
		}
		key, receipt, err := w.svc.SignEventReceipt(raw, []string{w.witnessKey})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.svc.Store.StoreKelEvent(witness.KelEvent{SignerAID: aid, SequenceNum: sn, EventJSON: string(raw),
			EventSAID: ev.SAID, StoredAt: time.Now().UTC().Format(time.RFC3339), RawBytesB64: base64.StdEncoding.EncodeToString(raw), CesrSignature: sig, Signatures: []string{sig}}); err != nil {
			t.Fatal(err)
		}
		if err := w.svc.Store.SaveIssuedReceipt(witness.IssuedReceipt{SignerAID: aid, EventSAID: ev.SAID, SequenceNum: sn,
			WitnessAID: key, CesrSignature: receipt}); err != nil {
			t.Fatal(err)
		}
		prior = ev.SAID
	}
	return prior
}
