package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/asset"
	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/store"
)

// logInTest is a key log engine whose log names owners, or cannot be read, and
// that counts how often it is asked.
type logInTest struct {
	unreadable atomic.Bool
	reads      atomic.Int64
	owners     atomic.Pointer[[]string]
}

func (d *doors) withLog(t *testing.T, owners ...string) *logInTest {
	t.Helper()
	l := &logInTest{}
	l.owners.Store(&owners)
	engine := acceptingKELDriver(t)
	engine.GetKelFunc = func(string) (*drivers.DriverKelResponse, error) {
		l.reads.Add(1)
		if l.unreadable.Load() {
			return nil, errors.New("it cannot be read")
		}
		return &drivers.DriverKelResponse{KEL: foundedByInTest(*l.owners.Load())}, nil
	}
	replaceStore(t, d.receiver, isInTest{d.receiver.DataStore, d.receiverAID})
	d.receiver.KeriDriver = engine
	return l
}

// foundedByInTest is the log of an identity whose inception names owners.
func foundedByInTest(owners []string) []map[string]interface{} {
	seals := make([]interface{}, 0, len(owners))
	for _, o := range owners {
		seals = append(seals, map[string]interface{}{"i": o, "s": drivers.OwnerSealSN, "d": o})
	}
	return []map[string]interface{}{{"t": "icp", "a": seals}}
}

func (d *doors) keysHeld(t *testing.T) bool {
	t.Helper()
	_, held, err := d.receiver.peerFor(d.senderAID)
	if err != nil {
		t.Fatal(err)
	}
	return held
}

func (d *doors) isOwned(t *testing.T) {
	t.Helper()
	if err := d.receiver.SealOwnerAuthority(OwnerAuthority{AID: d.senderAID, PublicKey: verkeyOf(bytes.Repeat([]byte{4}, 32))}); err != nil {
		t.Fatal(err)
	}
}

// assetsCannotBeRead gives the receiver a list of assets that is damaged.
func (d *doors) assetsCannotBeRead(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, store.AssetsFile), []byte(`{"a1": {"id": "a1"`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := asset.NewStore(dir)
	if st == nil {
		t.Fatal(err)
	}
	if _, err := st.ListAssets(); err == nil {
		t.Fatal("the damaged list was read")
	}
	d.receiver.assetHandler = &asset.Handler{Store: st}
}

// A contact whose keys the owner also gave at this computer, removed while the
// log that names the owners cannot be read, is not heard, then or afterwards.
// Its keys go once the log can be read.
func TestAContactRemovedWhileTheLogCannotBeReadIsNotHeard(t *testing.T) {
	d := newDoors(t)
	log := d.withLog(t)
	d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t), AddedByOwner: true})
	log.unreadable.Store(true)
	d.isTaken(t, "an accepted contact")
	d.isRemoved(t)
	d.isRefused(t, "while the log cannot be read", http.StatusServiceUnavailable)
	log.unreadable.Store(false)
	d.isNotTaken(t, "once the log can be read again")
	if d.keysHeld(t) {
		t.Error("the removed contact's keys are still held")
	}
}

// Nothing is sealed to a contact removed while the log could not be read, and
// the first attempt to, once it can be, ends its keys too.
func TestNothingIsSealedToAContactRemovedWhileTheLogCannotBeRead(t *testing.T) {
	for name, seal := range map[string]func(d *doors) error{
		"a message": func(d *doors) error {
			_, _, err := d.receiver.SendDIDCommMessage(d.receiverAID, d.senderAID, didcomm.TypeNotification, []byte(`{}`))
			return err
		},
		"a sealed request": func(d *doors) error {
			_, err := d.receiver.SealedRequest(t.Context(), d.receiverAID, d.senderAID, "GET", "/api/x", nil, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			reached := 0
			srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached++ }))
			defer srv.Close()
			d := newDoors(t)
			log := d.withLog(t)
			d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t), Endpoint: srv.URL + "/didcomm"})
			log.unreadable.Store(true)
			d.isRemoved(t)
			for _, unreadable := range []bool{true, false} {
				log.unreadable.Store(unreadable)
				if err := seal(d); err == nil || reached != 0 {
					t.Errorf("unreadable %v: answered %v, reached them %d times", unreadable, err, reached)
				}
				if held := d.keysHeld(t); held != unreadable {
					t.Errorf("unreadable %v: keys held %v", unreadable, held)
				}
			}
		})
	}
}

// An owner removed from the contacts is heard for as long as they are an owner,
// also where the owner once gave their keys at this computer. Their keys go when
// they are an owner no more.
func TestAnOwnerRemovedFromTheContactsIsHeardWhileTheyAreAnOwner(t *testing.T) {
	d := newDoors(t)
	log := d.withLog(t, d.senderAID)
	d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t), AddedByOwner: true})
	d.isRemoved(t)
	d.isTaken(t, "an owner")
	log.owners.Store(&[]string{"EANOTHER"})
	d.isNotTaken(t, "an owner no more")
	if d.keysHeld(t) {
		t.Error("the keys of somebody who is an owner no more, and no contact, are still held")
	}
}

// A contact removed while the log cannot be read, and then added again, is heard
// and written to as any contact is.
func TestAContactAddedAgainIsHeardWhileTheLogCannotBeRead(t *testing.T) {
	d := newDoors(t)
	log := d.withLog(t)
	log.unreadable.Store(true)
	d.isRemoved(t)
	agreesToHear(t, d.receiver, d.senderAID)
	d.isTaken(t, "a contact added again")
	if _, held, err := d.receiver.peerNotRemoved(d.senderAID); !held || err != nil {
		t.Errorf("their keys are not used (%v)", err)
	}
}

// An owner writes to their machine although its list of assets cannot be read:
// who the owner is does not depend on it.
func TestAnOwnerIsHeardWhileTheAssetsCannotBeRead(t *testing.T) {
	t.Run("whom it was sealed to", func(t *testing.T) {
		d := newDoors(t)
		d.isOwned(t)
		d.isRemoved(t)
		d.isTaken(t, "an owner")
		d.assetsCannotBeRead(t)
		d.isTaken(t, "an owner, while the assets cannot be read")
	})
	t.Run("whom its log names", func(t *testing.T) {
		d := newDoors(t)
		d.withLog(t, "EANOTHER", d.senderAID)
		d.isRemoved(t)
		d.assetsCannotBeRead(t)
		d.isTaken(t, "an owner, while the assets cannot be read")
	})
	t.Run("nobody's owner", func(t *testing.T) {
		d := newDoors(t)
		d.isRemoved(t)
		d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t)})
		d.assetsCannotBeRead(t)
		d.isRefused(t, "somebody who may be an AI agent held here", http.StatusServiceUnavailable)
	})
}

// An envelope that names a sender whose keys are held, and that nobody who holds
// those keys made, has nothing read to find out whether they are an owner.
func TestAnEnvelopeNobodyProvedHasNoLogRead(t *testing.T) {
	d := newDoors(t)
	log := d.withLog(t)
	d.isDeclined(t)

	var env didcomm.Envelope
	if err := json.Unmarshal(d.envelope(t, didcomm.TypeNotification, []byte(`{}`), nil), &env); err != nil {
		t.Fatal(err)
	}
	// What anybody can write: the sender's name, and nothing its keys made.
	env.Ciphertext = strings.Repeat("A", len(env.Ciphertext))
	raw, _ := json.Marshal(env)
	for i := 0; i < 20; i++ {
		givenTo(d.receiver.handleDIDCommInbound, raw)
		givenTo(d.receiver.handleSealedTransport, raw)
	}
	if n := log.reads.Load(); n != 0 {
		t.Errorf("40 envelopes that nobody proved had the key log read %d times", n)
	}
}

// Somebody who is proven and not heard has the log read a few times a second at
// most, whatever they send, and an owner is heard all the while.
func TestManyMessagesFromOneSenderReadTheLogAFewTimesAndKeepNoOwnerOut(t *testing.T) {
	d := newDoors(t)
	log := d.withLog(t)
	d.isDeclined(t)
	owner, err := didcomm.GenerateKeySet("EOWNER")
	if err != nil {
		t.Fatal(err)
	}
	did, err := owner.DID()
	if err != nil {
		t.Fatal(err)
	}
	d.receiver.peerInTest(t, "EOWNER", peerRecord{AID: "EOWNER", DID: *did})
	names := []string{"EOWNER"}
	log.owners.Store(&names)

	began := time.Now()
	const sent = 60
	for i := 0; i < sent/2; i++ {
		d.isNotTaken(t, "a contact the owner declined")
	}
	if heard, err := d.receiver.hearsOnceProven(peerRecord{AID: "EOWNER", DID: *did}, "EOWNER"); !heard || err != nil {
		t.Errorf("an owner is not heard meanwhile (%v)", err)
	}
	most := int64(ownerReadsPerSecond * (int(time.Since(began)/time.Second) + 2))
	if n := log.reads.Load(); n > most || n >= sent {
		t.Errorf("%d messages had the key log read %d times, more than %d", sent, n, most)
	}
}

// What the doors remember of the owners is the last answer for this identity and
// nothing else, and it is asked for again as soon as the second has passed.
func TestTheDoorsAskAgainWhoTheOwnersAre(t *testing.T) {
	d := newDoors(t)
	log := d.withLog(t, "EONE")
	for i := 0; i < 3*ownerReadsPerSecond; i++ {
		if owners, err := d.receiver.ownersForTheDoors(d.receiverAID); err != nil || len(owners) != 1 {
			t.Fatalf("answered %v (%v)", owners, err)
		}
	}
	log.owners.Store(&[]string{"EONE", "ETWO"})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if owners, _ := d.receiver.ownersForTheDoors(d.receiverAID); len(owners) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("an owner who was added is still not known")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Somebody the owner declined, whose keys here are not the ones they use now, may
// still ask to connect by proving who they are.
func TestSomebodyDeclinedMayAskWithProofOfTheirOwn(t *testing.T) {
	d := newDoors(t)
	d.withLog(t)
	asks := d.asksToConnect(t, nil)
	d.isDeclined(t)
	other, err := didcomm.GenerateKeySet(d.senderAID)
	if err != nil {
		t.Fatal(err)
	}
	old, err := other.DID()
	if err != nil {
		t.Fatal(err)
	}
	d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: *old})
	if rec := givenTo(d.receiver.handleDIDCommInbound, asks); rec.Code != http.StatusAccepted {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if c, _ := d.receiver.DataStore.GetContact(d.senderAID); c == nil || c.Status != "rejected" {
		t.Errorf("the owner's answer was changed: %+v", c)
	}
}

func (d *doors) isDeclined(t *testing.T) {
	t.Helper()
	if err := d.receiver.DataStore.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Bob", Status: "rejected"}); err != nil {
		t.Fatal(err)
	}
}

// removedMeanwhile is a store in which the owner removes the contact, on another
// device, once it has been read. A removal that has to wait for the reader is
// given a moment and then left to finish afterwards.
type removedMeanwhile struct {
	store.Store
	remove func()
	begun  *atomic.Bool
	done   chan struct{}
}

func (r removedMeanwhile) GetContact(aid string) (*store.ContactRecord, error) {
	c, err := r.Store.GetContact(aid)
	r.removeOnce()
	return c, err
}

func (r removedMeanwhile) ChangeContact(aid string, change func(*store.ContactRecord) error) error {
	return r.Store.ChangeContact(aid, func(c *store.ContactRecord) error {
		r.removeOnce()
		return change(c)
	})
}

func (r removedMeanwhile) removeOnce() {
	if r.begun.CompareAndSwap(false, true) {
		go func() { defer close(r.done); r.remove() }()
		select {
		case <-r.done:
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// changedWhileItIsRemoved gives the receiver's owner's change to handler while
// the contact is removed, and waits for both. It returns the contacts.
func (d *doors) changedWhileItIsRemoved(t *testing.T, method, path string, handler http.HandlerFunc, body string) store.Store {
	t.Helper()
	inner := d.receiver.DataStore
	r := removedMeanwhile{Store: inner, begun: &atomic.Bool{}, done: make(chan struct{}), remove: func() {
		if err := d.receiver.forgetContact(store.ContactRecord{AID: d.senderAID}); err != nil {
			t.Error(err)
		}
	}}
	replaceStore(t, d.receiver, r)
	router := chi.NewRouter()
	router.Method(method, "/contacts/{aid}"+path, handler)
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/contacts/"+d.senderAID+path, strings.NewReader(body)))
	if !r.begun.Load() {
		t.Fatal("the contact was not removed")
	}
	<-r.done
	return inner
}

// A contact removed on one device while another renames, accepts or declines it
// stays removed, and so do its keys.
func TestAContactRemovedWhileItIsChangedStaysRemoved(t *testing.T) {
	for name, c := range map[string]struct {
		status, method, path, body string
		handler                    func(*CoreServer) http.HandlerFunc
	}{
		"renamed": {"accepted", http.MethodPut, "", `{"alias":"Bobby"}`,
			func(s *CoreServer) http.HandlerFunc { return s.handleUpdateContact }},
		"accepted": {"pending_inbound", http.MethodPost, "/accept", `{}`,
			func(s *CoreServer) http.HandlerFunc { return s.handleAcceptContact }},
		"declined": {"pending_inbound", http.MethodPost, "/reject", `{}`,
			func(s *CoreServer) http.HandlerFunc { return s.handleRejectContact }},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDoors(t)
			if err := d.receiver.DataStore.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Bob", Status: c.status}); err != nil {
				t.Fatal(err)
			}
			contacts := d.changedWhileItIsRemoved(t, c.method, c.path, c.handler(d.receiver), c.body)
			d.receiver.waitForBackground(backgroundStopWait)
			if held, err := contacts.GetContact(d.senderAID); held != nil || err != nil {
				t.Errorf("the removed contact is back: %+v (%v)", held, err)
			}
			if d.keysHeld(t) {
				t.Error("its keys are held")
			}
		})
	}
}

// The next message of a contact removed while it was renamed is not taken,
// although its keys could be asked for at its own address.
func TestAContactRemovedWhileItIsRenamedIsNotHeardAtItsNextMessage(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	d := newDoors(t)
	d.receiver.KeriDriver = nil
	d.anchored(t)
	did := d.senderDID(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(did) }))
	defer srv.Close()
	ownerRecordsLocalPeer(t, d.receiver, srv.URL)
	if err := d.receiver.DataStore.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Bob", Status: "accepted",
		ContactSource: "keri", OobiURL: srv.URL + "/public/oobi/" + d.senderAID}); err != nil {
		t.Fatal(err)
	}
	d.changedWhileItIsRemoved(t, http.MethodPut, "", d.receiver.handleUpdateContact, `{"alias":"Bobby"}`)
	d.isNotTaken(t, "a contact that was removed")
}

// The keys a contact proved are not kept when it was removed before they are.
func TestTheProvenKeysOfARemovedContactAreNotKept(t *testing.T) {
	d := newDoors(t)
	d.isRemoved(t)
	d.anchored(t)
	err := d.receiver.registerPeerFromVerifiedHistory(d.senderAID, "https://bob.example/public/oobi/"+d.senderAID)
	if !errors.Is(err, errNoSuchContact) {
		t.Errorf("answered %v", err)
	}
	if d.keysHeld(t) {
		t.Error("its keys are held")
	}
}

// A change to a contact that is not held, or not waiting, is answered so.
func TestAChangeToAContactThatIsNotThereIsAnsweredSo(t *testing.T) {
	d := newDoors(t)
	r := chi.NewRouter()
	r.Put("/contacts/{aid}", d.receiver.handleUpdateContact)
	r.Post("/contacts/{aid}/accept", d.receiver.handleAcceptContact)
	r.Post("/contacts/{aid}/reject", d.receiver.handleRejectContact)
	answered := func(method, path, body string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w.Code
	}
	if got := answered(http.MethodPost, "/contacts/"+d.senderAID+"/accept", `{}`); got != http.StatusBadRequest {
		t.Errorf("accepting a contact that is not waiting was answered %d", got)
	}
	if got := answered(http.MethodPut, "/contacts/"+d.senderAID, `{"contact_category":"no such"}`); got != http.StatusBadRequest {
		t.Errorf("a category that is none was answered %d", got)
	}
	for _, c := range [][3]string{{http.MethodPut, "", `{"alias":"x"}`}, {http.MethodPost, "/accept", `{}`}, {http.MethodPost, "/reject", `{}`}} {
		if got := answered(c[0], "/contacts/ENOBODY"+c[1], c[2]); got != http.StatusNotFound {
			t.Errorf("%s %s of nobody was answered %d", c[0], c[1], got)
		}
	}
}

// unreadInTest is a store in which one list cannot be read.
type unreadInTest struct {
	store.Store
	contacts, identity, owned bool
}

var errUnreadInTest = errors.New("it cannot be read")

func (u unreadInTest) GetContact(aid string) (*store.ContactRecord, error) {
	if u.contacts {
		return nil, errUnreadInTest
	}
	return u.Store.GetContact(aid)
}

func (u unreadInTest) GetIdentity() (*store.IdentityState, error) {
	if u.identity {
		return nil, errUnreadInTest
	}
	return u.Store.GetIdentity()
}

func (u unreadInTest) MachineOwnerIdentities() ([]store.MachineOwnerIdentity, error) {
	if u.owned {
		return nil, errUnreadInTest
	}
	return u.Store.MachineOwnerIdentities()
}

// Whichever list cannot be read, whom the machine was sealed to is heard, and of
// anybody else it is said that it cannot be told. Nothing about them is changed.
func TestAnOwnerIsHeardWhicheverListCannotBeRead(t *testing.T) {
	for name, u := range map[string]unreadInTest{
		"the contacts":        {contacts: true},
		"the identity":        {identity: true},
		"the machines it has": {owned: true},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDoors(t)
			d.withLog(t)
			d.isDeclined(t)
			inner := d.receiver.DataStore
			u.Store = inner
			replaceStore(t, d.receiver, u)
			d.isRefused(t, "a contact the owner declined", http.StatusServiceUnavailable)
			d.isOwned(t)
			d.isTaken(t, "an owner")
			if c, err := inner.GetContact(d.senderAID); err != nil || c == nil || c.Status != "rejected" {
				t.Errorf("the contact was changed: %+v (%v)", c, err)
			}
		})
	}
}

// While the contacts cannot be read, a request to connect that the keys held do
// not open is put off, and no contact is written.
func TestNobodyAsksToConnectWhileTheContactsCannotBeRead(t *testing.T) {
	d := newDoors(t)
	d.withLog(t)
	other, err := didcomm.GenerateKeySet(d.senderAID)
	if err != nil {
		t.Fatal(err)
	}
	old, err := other.DID()
	if err != nil {
		t.Fatal(err)
	}
	d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: *old})
	inner := d.receiver.DataStore
	replaceStore(t, d.receiver, unreadInTest{Store: inner, contacts: true})
	if rec := givenTo(d.receiver.handleDIDCommInbound, d.asksToConnect(t, nil)); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if c, _ := inner.GetContact(d.senderAID); c == nil || c.Status != "accepted" {
		t.Errorf("the contact was changed: %+v", c)
	}
}

// Somebody declined whose keys are still the ones held may ask to connect too.
func TestSomebodyDeclinedMayAskWithTheKeysHeld(t *testing.T) {
	d := newDoors(t)
	d.withLog(t)
	d.isDeclined(t)
	if rec := givenTo(d.receiver.handleDIDCommInbound, d.asksToConnect(t, nil)); rec.Code != http.StatusAccepted {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
}

// A contact removed while the log could not be read, and added again at another
// address, is written to at that one.
func TestAContactAddedAgainIsWrittenToWhereTheyAreNow(t *testing.T) {
	const old = "https://old.example/didcomm"
	for name, again := range map[string]func(d *doors, at string) error{
		"its keys are asked for": func(d *doors, at string) error { return d.receiver.rememberPeerAt(d.senderAID, at) },
		"its keys were proven": func(d *doors, at string) error {
			return d.receiver.registerPeerFromVerifiedHistory(d.senderAID, at+"/public/oobi/"+d.senderAID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			d := newDoors(t)
			log := d.withLog(t)
			d.anchored(t)
			did := d.senderDID(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(did) }))
			defer srv.Close()
			d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: did, Endpoint: old})
			log.unreadable.Store(true)
			d.isRemoved(t)
			ownerRecordsLocalPeer(t, d.receiver, srv.URL)
			if err := d.receiver.DataStore.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Bob", Status: "accepted",
				ContactSource: "keri", OobiURL: srv.URL + "/public/oobi/" + d.senderAID}); err != nil {
				t.Fatal(err)
			}
			// An address somebody else gives does not replace the one held.
			if err := d.receiver.rememberPeer(d.senderAID, "https://elsewhere.example", false); err != nil {
				t.Error(err)
			}
			if p, _, _ := d.receiver.peerFor(d.senderAID); p.Endpoint != old {
				t.Errorf("the address became %s", p.Endpoint)
			}
			if err := again(d, srv.URL); err != nil {
				t.Fatal(err)
			}
			if p, held, err := d.receiver.peerFor(d.senderAID); !held || err != nil || p.Removed || p.Endpoint != srv.URL+"/didcomm" {
				t.Errorf("held %v (%v), removed %v, written to at %s", held, err, p.Removed, p.Endpoint)
			}
		})
	}
}

// removedBeforeItIsSaved is a store in which the owner removes the contact while
// its category is changed, and not when it is only read.
type removedBeforeItIsSaved struct{ removedMeanwhile }

func (r removedBeforeItIsSaved) GetContact(aid string) (*store.ContactRecord, error) {
	return r.Store.GetContact(aid)
}

// An organisation removed from the contacts while its invite is read stays
// removed.
func TestAnOrganisationRemovedWhileItsInviteIsReadStaysRemoved(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	d := newDoors(t)
	d.receiver.KeriDriver = nil
	d.anchored(t)
	did := d.senderDID(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/didcomm/did" {
			json.NewEncoder(w).Encode(did)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"aid": d.senderAID, "alias": "Org", "public_key": "Dx"})
	}))
	defer srv.Close()
	oobi := srv.URL + "/public/oobi/" + d.senderAID
	inner := d.receiver.DataStore
	if err := inner.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Org", Status: "accepted",
		ContactCategory: "general", ContactSource: "keri", OobiURL: oobi}); err != nil {
		t.Fatal(err)
	}
	r := removedMeanwhile{Store: inner, begun: &atomic.Bool{}, done: make(chan struct{}), remove: func() {
		if err := d.receiver.forgetContact(store.ContactRecord{AID: d.senderAID}); err != nil {
			t.Error(err)
		}
	}}
	replaceStore(t, d.receiver, removedBeforeItIsSaved{r})
	d.receiver.keepTheOrganisationAsAContact(d.senderAID, oobi)
	if !r.begun.Load() {
		t.Fatal("the contact was not removed")
	}
	<-r.done
	if c, err := inner.GetContact(d.senderAID); c != nil || err != nil {
		t.Errorf("the removed contact is back: %+v (%v)", c, err)
	}
	d.isNotTaken(t, "a contact that was removed")
}

// Raising a contact's category never lowers it, and adds nobody.
func TestRaisingAContact(t *testing.T) {
	s := newDoors(t).receiver
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: "EBOB", Status: "accepted", ContactCategory: "general"}); err != nil {
		t.Fatal(err)
	}
	for _, tier := range []string{"professional", "general"} {
		if c, err := s.raiseContactTo(tier, "EBOB"); err != nil || c.ContactCategory != "professional" {
			t.Errorf("raised to %s: %+v (%v)", tier, c, err)
		}
	}
	if _, err := s.raiseContactTo("general", "ENOBODY"); !errors.Is(err, errNoSuchContact) {
		t.Errorf("nobody was answered %v", err)
	}
}

// Where the log is slow to read, whoever waits together shares one reading, so an
// owner does not queue behind somebody's many messages.
func TestWhoeverWaitsForTheOwnersSharesOneReading(t *testing.T) {
	d := newDoors(t)
	var reads atomic.Int64
	first, goOn := make(chan struct{}), make(chan struct{})
	engine := acceptingKELDriver(t)
	engine.GetKelFunc = func(string) (*drivers.DriverKelResponse, error) {
		if reads.Add(1) == 1 {
			close(first)
			<-goOn
		}
		return &drivers.DriverKelResponse{KEL: foundedByInTest([]string{"EOWNER"})}, nil
	}
	d.receiver.KeriDriver = engine
	var wg sync.WaitGroup
	ask := func() {
		defer wg.Done()
		if owners, err := d.receiver.ownersForTheDoors(d.receiverAID); err != nil || len(owners) != 1 {
			t.Errorf("answered %v (%v)", owners, err)
		}
	}
	wg.Add(1)
	go ask()
	<-first
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go ask()
	}
	time.Sleep(200 * time.Millisecond) // all of them wait
	close(goOn)
	wg.Wait()
	if n := reads.Load(); n != 2 {
		t.Errorf("the log was read %d times, not once for the first and once for all who waited", n)
	}
}
