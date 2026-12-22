package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// A machine granted again while the key is on another device waits for that
// device to sign. When it signs, the grant is taken up here in more than one
// write, and a request the machine makes between them is answered as the
// machine stands: still waiting until the grant is in force, then granted.
// Never as a machine whose record has lost its grant.

// atEveryCredentialWrite runs check before and after each credential this
// store keeps for holder, and each thing it keeps or ends that waits for the
// device, which is where adopting a grant, or building it again, writes.
type atEveryCredentialWrite struct {
	store.Store
	holder string
	check  func(when string)
	busy   bool
}

// around runs write with check either side, unless a check is already
// running (a check reads through this store too).
func (a *atEveryCredentialWrite) around(what string, write func() error) error {
	if a.busy {
		return write()
	}
	a.busy = true
	defer func() { a.busy = false }()
	a.check("before " + what)
	err := write()
	a.check("after " + what)
	return err
}

func (a *atEveryCredentialWrite) SaveCredential(rec store.CredentialRecord) error {
	if rec.HolderAID != a.holder {
		return a.Store.SaveCredential(rec)
	}
	return a.around("the "+rec.Status+" grant is kept", func() error { return a.Store.SaveCredential(rec) })
}

func (a *atEveryCredentialWrite) SavePendingIssuance(id, body string) error {
	return a.around("what waits is kept", func() error { return a.Store.SavePendingIssuance(id, body) })
}

func (a *atEveryCredentialWrite) DeletePendingIssuance(id string) error {
	return a.around("what waited is ended", func() error { return a.Store.DeletePendingIssuance(id) })
}

// aRegrantWaitingForTheDevice is the controller world's machine granted
// again, renamed, with the key elsewhere and the withdrawal of its first grant
// signed, so that only its new grant waits.
func aRegrantWaitingForTheDevice(t *testing.T) (*controllerWorld, *elsewhere, store.SigningRequest) {
	t.Helper()
	w := newControllerWorld(t)
	resetSeenSignatures(t)
	w.s.localOwnerSecret = testOwnerSecret
	e := moveTheKeyElsewhere(t, w.s)
	g, _, _ := e.s.controllers().Get(w.ctlAID)
	g.Label = "the laptop, renamed"
	if rec := e.pairMachine(t, g); rec.Code != http.StatusOK {
		t.Fatalf("granting again: %d %s", rec.Code, rec.Body.String())
	}
	withdrawIt(t, e)
	reqs := waiting(t, e.s)
	if len(reqs) != 1 || !isGrantKind(reqs[0].Kind) || reqs[0].Kind == signingKindRevocation {
		t.Fatalf("the new grant does not wait: %+v", reqs)
	}
	return w, e, reqs[0]
}

func TestARegrantedMachineIsAdmittedWhileItsGrantIsAdopted(t *testing.T) {
	w, e, req := aRegrantWaitingForTheDevice(t)
	var refused []string
	replaceStore(t, e.s, &atEveryCredentialWrite{Store: e.s.DataStore, holder: w.ctlAID, check: func(when string) {
		if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in {
			refused = append(refused, when+": "+body)
		}
	}})
	if rec := fulfil(t, e.s, req, e.seed); rec.Code != http.StatusOK {
		t.Fatalf("the device's signature: %d %s", rec.Code, rec.Body.String())
	}
	if len(refused) != 0 {
		t.Fatalf("the machine was refused while its grant was adopted:\n%s", strings.Join(refused, "\n"))
	}
	if got, _, _ := e.s.controllers().Get(w.ctlAID); got.CredentialSAID == "" || got.CredentialPending {
		t.Fatalf("the machine is still waiting: %+v", got)
	}
	if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in {
		t.Fatalf("the machine granted again is refused: %s", body)
	}
}

// Where the grant the device signed is not in force here (the machine was
// changed underneath while it waited), the machine is refused for that, and
// not as a machine whose record lost its grant.
func TestARegrantNotInForceRefusesTheMachineForWhatHappened(t *testing.T) {
	w, e, req := aRegrantWaitingForTheDevice(t)
	row, _, _ := e.s.controllers().Get(w.ctlAID)
	row.Label = "somebody else's"
	if err := e.s.controllers().Put(row); err != nil {
		t.Fatal(err)
	}
	var wrong []string
	replaceStore(t, e.s, &atEveryCredentialWrite{Store: e.s.DataStore, holder: w.ctlAID, check: func(when string) {
		if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in && strings.Contains(body, "no longer names its grant") {
			wrong = append(wrong, when+": "+body)
		}
	}})
	if rec := fulfil(t, e.s, req, e.seed); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "is not in force here") {
		t.Fatalf("signing the grant of a machine changed underneath was answered %d %s", rec.Code, rec.Body.String())
	}
	if len(wrong) != 0 {
		t.Fatalf("the machine was refused for the wrong reason while its grant was taken up:\n%s", strings.Join(wrong, "\n"))
	}
	refusedSaying(t, e.s, w.ctlAID, w.ctlSeed, "is not in force here")
}

// Where what the device signed was built on a key log that has moved on, it is
// built again and asked for afresh, and the machine reads as waiting all
// through: it is waiting, for the grant built again.
func TestARegrantedMachineWaitsWhileItsStaleGrantIsBuiltAgain(t *testing.T) {
	w, e, stale := aRegrantWaitingForTheDevice(t)
	body, _, _ := e.s.DataStore.GetPendingIssuance(stale.ID)
	var p pendingIssuance
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatal(err)
	}
	p.Prepared.Prior = "Ethe-key-log-moved-on"
	nb, _ := json.Marshal(p)
	recordDB(t, e.s).Exec(`UPDATE pending_issuances SET body=? WHERE signing_request_id=?`, string(nb), stale.ID)
	var refused []string
	replaceStore(t, e.s, &atEveryCredentialWrite{Store: e.s.DataStore, holder: w.ctlAID, check: func(when string) {
		if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in {
			refused = append(refused, when+": "+body)
		}
	}})
	if rec := fulfil(t, e.s, stale, e.seed); rec.Code != http.StatusConflict {
		t.Fatalf("a stale grant was answered %d %s", rec.Code, rec.Body.String())
	}
	if len(refused) != 0 {
		t.Fatalf("the machine was refused while its grant was built again:\n%s", strings.Join(refused, "\n"))
	}
	fresh := waiting(t, e.s)
	if len(fresh) != 1 || fresh[0].ID == stale.ID {
		t.Fatalf("the stale grant was not asked for afresh: %+v", fresh)
	}
	if rec := fulfil(t, e.s, fresh[0], e.seed); rec.Code != http.StatusOK {
		t.Fatalf("the grant built again: %d %s", rec.Code, rec.Body.String())
	}
	if len(refused) != 0 {
		t.Fatalf("the machine was refused while the grant built again was adopted:\n%s", strings.Join(refused, "\n"))
	}
	if got, _, _ := e.s.controllers().Get(w.ctlAID); got.CredentialSAID == "" || got.CredentialPending {
		t.Fatalf("the machine is still waiting: %+v", got)
	}
}

// The device's signature can also reach this Identity Agent through an
// adoption pass (from the witnessed log, or offered late), rather than as the
// answer to its request. The machine is admitted throughout that too.
func TestARegrantedMachineIsAdmittedWhileAnAdoptionPassTakesUpItsGrant(t *testing.T) {
	w, e, req := aRegrantWaitingForTheDevice(t)
	var refused []string
	replaceStore(t, e.s, &atEveryCredentialWrite{Store: e.s.DataStore, holder: w.ctlAID, check: func(when string) {
		if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in {
			refused = append(refused, when+": "+body)
		}
	}})
	n, err := e.s.adoptWhatTheDeviceSigned(&heldEvent{RawB64: req.PayloadB64, Signature: signWith(req, e.seed)})
	if err != nil || n != 1 {
		t.Fatalf("the adoption pass took up %d: %v", n, err)
	}
	if len(refused) != 0 {
		t.Fatalf("the machine was refused while an adoption pass took up its grant:\n%s", strings.Join(refused, "\n"))
	}
	if got, _, _ := e.s.controllers().Get(w.ctlAID); got.CredentialSAID == "" || got.CredentialPending {
		t.Fatalf("the machine is still waiting: %+v", got)
	}
}

// A signature that arrives after its request expired is taken up by an
// adoption pass, not in force. The machine is refused for that, and never as
// one whose record lost its grant.
func TestALateSignatureRefusesTheMachineForWhatHappened(t *testing.T) {
	w, e, req := aRegrantWaitingForTheDevice(t)
	expireTheRequest(t, e, req.ID)
	var wrong []string
	replaceStore(t, e.s, &atEveryCredentialWrite{Store: e.s.DataStore, holder: w.ctlAID, check: func(when string) {
		if in, _, body := admitted(t, e.s, w.ctlAID, w.ctlSeed); !in && strings.Contains(body, "no longer names its grant") {
			wrong = append(wrong, when+": "+body)
		}
	}})
	if rec := fulfil(t, e.s, req, e.seed); !strings.Contains(rec.Body.String(), `"in_force":false`) {
		t.Fatalf("the late signature was answered %d %s", rec.Code, rec.Body.String())
	}
	if len(wrong) != 0 {
		t.Fatalf("the machine was refused for the wrong reason while the late grant was taken up:\n%s", strings.Join(wrong, "\n"))
	}
	refusedSaying(t, e.s, w.ctlAID, w.ctlSeed, "is not in force here")
}

// failsToKeepAWithdrawnGrant cannot keep a grant not in force for holder.
type failsToKeepAWithdrawnGrant struct {
	store.Store
	holder string
}

func (f *failsToKeepAWithdrawnGrant) SaveCredential(rec store.CredentialRecord) error {
	if rec.HolderAID == f.holder && rec.Status == credentialStatusWithdrawing {
		return errors.New("the disk is full")
	}
	return f.Store.SaveCredential(rec)
}

// Taking up a late signature runs inside an adoption pass, which is one at a
// time. When it fails, with a grant for another machine kept behind it, what
// is kept behind is not built from inside the pass: building it issues, and
// issuing starts a pass of its own, which would wait for this one for ever.
func TestALateSignatureThatCannotBeKeptDoesNotStopAdoption(t *testing.T) {
	w, e, req := aRegrantWaitingForTheDevice(t)
	expireTheRequest(t, e, req.ID)
	owner, _ := e.s.DataStore.GetIdentity()
	behind, _ := json.Marshal(pendingIssuance{Kind: waitingBehind, Spec: grantSpec{
		Schema: schemas.ControllerGrant.Schema.SAID, Issuer: owner.AID, Holder: "Eanother-machine",
		Claims: map[string]interface{}{},
	}})
	if err := e.s.DataStore.SavePendingIssuance(waitingBehind+"-00000000000000000001", string(behind)); err != nil {
		t.Fatal(err)
	}
	replaceStore(t, e.s, &failsToKeepAWithdrawnGrant{Store: e.s.DataStore, holder: w.ctlAID})
	answered := make(chan int, 1)
	go func() { answered <- fulfil(t, e.s, req, e.seed).Code }()
	select {
	case <-answered:
	case <-time.After(30 * time.Second):
		t.Fatal("the late signature was never answered: the adoption pass waits on itself")
	}
}

// expireTheRequest marks a request the device was asked expired here.
func expireTheRequest(t *testing.T, e *elsewhere, id string) {
	t.Helper()
	r, err := e.s.DataStore.GetSigningRequest(id)
	if err != nil || r == nil {
		t.Fatalf("the request: %v", err)
	}
	r.Status = SigningStatusExpired
	if err := e.s.DataStore.SaveSigningRequest(*r); err != nil {
		t.Fatal(err)
	}
}
