package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/asset"
	"identity-agent-core/didcomm"
	"identity-agent-core/drivers"
	"identity-agent-core/store"
)

// messageIn sends one message to the receiver's inbox and reports its answer
// and whether the message was kept.
func (d *doors) messageIn(t *testing.T) (status int, kept bool) {
	t.Helper()
	id := newMessageID()
	rec := givenTo(d.receiver.handleDIDCommInbound,
		d.envelope(t, didcomm.TypeNotification, []byte(`{"title":"hello"}`), func(j *didcomm.JWM) { j.ID = id }))
	n, err := d.receiver.DataStore.GetNotification(id)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Code, n != nil
}

// requestIn sends one sealed request and reports its answer and whether it ran.
func (d *doors) requestIn(t *testing.T) (status int, ran bool) {
	t.Helper()
	before := len(d.ran)
	rec := givenTo(d.receiver.handleSealedTransport, d.envelope(t, sealedRequestType, aRequestFor("GET", "/api/x"), nil))
	return rec.Code, len(d.ran) > before
}

func (d *doors) isRefused(t *testing.T, why string, want int) {
	t.Helper()
	if status, kept := d.messageIn(t); status != want || kept {
		t.Errorf("%s: a message was answered %d, kept %v", why, status, kept)
	}
	if status, ran := d.requestIn(t); status != want || ran {
		t.Errorf("%s: a sealed request was answered %d, run %v", why, status, ran)
	}
}

func (d *doors) isTaken(t *testing.T, why string) {
	t.Helper()
	if status, kept := d.messageIn(t); status != http.StatusAccepted || !kept {
		t.Errorf("%s: a message was answered %d, kept %v", why, status, kept)
	}
	if status, ran := d.requestIn(t); status != http.StatusOK || !ran {
		t.Errorf("%s: a sealed request was answered %d, run %v", why, status, ran)
	}
}

func (d *doors) isNotTaken(t *testing.T, why string) {
	t.Helper()
	d.isRefused(t, why, http.StatusForbidden)
}

// Removing a contact ends its messages in both directions, at both doors, until
// the owner adds them again.
func TestARemovedContactNeitherWritesNorIsWrittenTo(t *testing.T) {
	d := newDoors(t)
	d.isTaken(t, "an accepted contact")
	d.isRemoved(t)
	d.isNotTaken(t, "a contact that was removed")
	if _, _, err := d.receiver.SendDIDCommMessage(d.receiverAID, d.senderAID, didcomm.TypeNotification, []byte(`{}`)); err == nil {
		t.Error("a message to them was sent")
	}
	agreesToHear(t, d.receiver, d.senderAID)
	d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t)})
	d.isTaken(t, "a contact added again")
}

// A removed contact that asks to connect is a stranger asking: the request
// waits for the owner, and one that has lapsed is not taken.
func TestARemovedContactMayAskAgain(t *testing.T) {
	d := newDoors(t)
	d.receiver.KeriDriver = acceptingKELDriver(t)
	d.isRemoved(t)
	old := d.asksToConnect(t, func(j *didcomm.JWM) { j.ExpiresTime = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) })
	if rec := givenTo(d.receiver.handleDIDCommInbound, old); rec.Code != http.StatusForbidden {
		t.Errorf("a lapsed request to connect was answered %d", rec.Code)
	}
	if c, _ := d.receiver.DataStore.GetContact(d.senderAID); c != nil {
		t.Errorf("a lapsed request left a contact that is %s", c.Status)
	}
	if rec := givenTo(d.receiver.handleDIDCommInbound, d.asksToConnect(t, nil)); rec.Code != http.StatusAccepted {
		t.Errorf("a request to connect was answered %d %s", rec.Code, rec.Body)
	}
	if c, _ := d.receiver.DataStore.GetContact(d.senderAID); c == nil || c.Status != "pending_inbound" {
		t.Errorf("the request did not come before the owner: %+v", c)
	}
	d.isNotTaken(t, "somebody who waits for an answer")
}

func (d *doors) isRemoved(t *testing.T) {
	t.Helper()
	r := chi.NewRouter()
	r.Delete("/contacts/{aid}", d.receiver.handleDeleteContact)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/contacts/"+d.senderAID, nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("removing the contact was answered %d %s", w.Code, w.Body)
	}
}

// The keys alone let nobody in: what counts is whether the owner's word for
// the sender stands now, or that the sender is one of the owner's own.
func TestWhoseMessagesTheInboxTakes(t *testing.T) {
	d := newDoors(t)
	s := d.receiver
	contact := func(status string) {
		t.Helper()
		if err := s.DataStore.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Bob", Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	for _, status := range []string{"pending_inbound", "rejected", "", "anything else"} {
		contact(status)
		d.isNotTaken(t, "a contact that is "+status)
	}
	for _, status := range []string{"accepted", "pending_outbound", "verified", "unverified", "unchecked"} {
		contact(status)
		d.isTaken(t, "a contact that is "+status)
	}
	if err := s.DataStore.DeleteContact(d.senderAID); err != nil {
		t.Fatal(err)
	}
	d.isNotTaken(t, "nobody the owner knows")

	s.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t), AddedByOwner: true})
	d.isTaken(t, "a peer the owner added by its keys")
	contact("rejected")
	d.isNotTaken(t, "a peer the owner added and then declined")
}

// An owner writes to their machine without being its contact, and removing them
// from its contacts does not take their keys: those are what it knows them by.
func TestAnOwnerIsHeardAndKeepsTheirKeysWithoutBeingAContact(t *testing.T) {
	d := newDoors(t)
	if err := d.receiver.SealOwnerAuthority(OwnerAuthority{AID: d.senderAID, PublicKey: verkeyOf(bytes.Repeat([]byte{4}, 32))}); err != nil {
		t.Fatal(err)
	}
	d.isRemoved(t)
	d.isTaken(t, "an owner")
}

// A device hears the Identity Agent one of its owner identities owns, and one
// it gave up no more.
func TestADeviceHearsWhatItOwns(t *testing.T) {
	d := newDoors(t)
	d.isRemoved(t)
	owned := store.MachineOwnerIdentity{AID: "EOWNER", AnchoredM: d.senderAID}
	replaceStore(t, d.receiver, ownsInTest{d.receiver.DataStore, &owned})
	d.receiver.peerInTest(t, d.senderAID, peerRecord{AID: d.senderAID, DID: d.senderDID(t)})
	d.isTaken(t, "an Identity Agent it owns")
	owned.GivenUpFor = d.senderAID
	d.isNotTaken(t, "one it gave up")
}

type ownsInTest struct {
	store.Store
	owned *store.MachineOwnerIdentity
}

func (o ownsInTest) MachineOwnerIdentities() ([]store.MachineOwnerIdentity, error) {
	return []store.MachineOwnerIdentity{*o.owned}, nil
}

func (d *doors) senderDID(t *testing.T) didcomm.DID {
	t.Helper()
	did, err := d.ks.DID()
	if err != nil {
		t.Fatal(err)
	}
	return *did
}

func (s *CoreServer) peerInTest(t *testing.T, aid string, p peerRecord) {
	t.Helper()
	didcommMu.Lock()
	defer didcommMu.Unlock()
	peers := s.peersInTest()
	peers[aid] = p
	if err := s.savePeers(peers); err != nil {
		t.Fatal(err)
	}
}

// What is asked of a contact before the owner removes it, and answered after,
// brings back neither the contact nor its keys.
func TestAnAnswerThatComesAfterTheRemovalChangesNothing(t *testing.T) {
	for name, keysHeld := range map[string]bool{"its keys are asked for": false, "its address is asked": true} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			d := newDoors(t)
			d.receiver.KeriDriver = nil
			d.anchored(t)
			did, asked := d.senderDID(t), 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if asked++; asked == 1 {
					d.isRemoved(t)
				}
				if r.URL.Path == "/api/didcomm/did" {
					json.NewEncoder(w).Encode(did)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"aid": d.senderAID, "alias": "Bob", "public_key": "Dx"})
			}))
			defer srv.Close()
			oobi := srv.URL + "/public/oobi/" + d.senderAID
			if !keysHeld {
				d.isUnknown(t)
			}
			if err := d.receiver.DataStore.SaveContact(store.ContactRecord{AID: d.senderAID, Alias: "Bob",
				Status: "accepted", ContactSource: "keri", OobiURL: oobi}); err != nil {
				t.Fatal(err)
			}
			body, _ := json.Marshal(contactExchange{Kind: "introduction", SenderOOBI: oobi, SenderAlias: "Bob"})
			givenTo(d.receiver.handleDIDCommInbound, d.envelope(t, didcomm.TypeContactRequest, body, nil))
			if asked == 0 {
				t.Fatal("nothing was asked of the contact")
			}
			if c, err := d.receiver.DataStore.GetContact(d.senderAID); c != nil || err != nil {
				t.Errorf("the contact is back: %+v (%v)", c, err)
			}
			if _, held, err := d.receiver.peerFor(d.senderAID); held || err != nil {
				t.Errorf("its keys are held again (%v)", err)
			}
			d.isNotTaken(t, "a contact that was removed")
		})
	}
}

// An AI agent held here, and a sender an add-on answers for, write here without
// being contacts.
func TestOnesOwnAndAnAddonsSendersAreHeard(t *testing.T) {
	d := newDoors(t)
	h, err := asset.NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	d.receiver.assetHandler = h
	if err := d.receiver.DataStore.DeleteContact(d.senderAID); err != nil {
		t.Fatal(err)
	}
	d.isNotTaken(t, "nobody the owner knows")

	held := asset.Asset{ID: "agent-1", AssetType: "ai_agent", PairwiseAID: d.senderAID}
	if err := h.Store.UpsertAsset(held); err != nil {
		t.Fatal(err)
	}
	d.isTaken(t, "an AI agent held here")
	held.ApprovalPending = true
	if err := h.Store.UpsertAsset(held); err != nil {
		t.Fatal(err)
	}
	d.isNotTaken(t, "an AI agent nobody approved yet")

	onlyAddons(t, Addon{ID: "test", SealedSender: func(_ *CoreServer, kid string) (didcomm.DID, bool) {
		return d.senderDID(t), kid == d.senderAID
	}})
	d.isTaken(t, "a sender an add-on answers for")
}

// While the log that names the owners cannot be read, whether the sender is one
// is not known: whom the machine was sealed to is let in, as their own request
// would be, anybody else is told to try later, and a contact can be removed.
func TestWhoIsHeardWhileTheLogCannotBeRead(t *testing.T) {
	d := newDoors(t)
	replaceStore(t, d.receiver, isInTest{d.receiver.DataStore, d.receiverAID})
	engine := acceptingKELDriver(t)
	engine.GetKelFunc = func(string) (*drivers.DriverKelResponse, error) { return nil, errors.New("it cannot be read") }
	d.receiver.KeriDriver = engine
	d.isRemoved(t)
	d.isRefused(t, "a contact that was removed", http.StatusServiceUnavailable)
	if err := d.receiver.SealOwnerAuthority(OwnerAuthority{AID: d.senderAID, PublicKey: verkeyOf(bytes.Repeat([]byte{4}, 32))}); err != nil {
		t.Fatal(err)
	}
	d.isTaken(t, "whom it was sealed to")
}

// An owner elsewhere gives their own keys, which says nothing of whether they
// are to be heard once they are no owner.
func TestSomebodyWhoIsNoOwnerAnyMoreIsNotHeard(t *testing.T) {
	d := newDoors(t)
	d.isUnknown(t)
	body, _ := json.Marshal(map[string]any{"did": d.senderDID(t)})
	r := httptest.NewRequest(http.MethodPost, "/api/didcomm/peers", bytes.NewReader(body))
	r.Header.Set(headerSealedFrom, d.senderAID)
	r = r.WithContext(context.WithValue(r.Context(), theGateAdmittedTheOwnerKey{}, ownerSealed))
	w := httptest.NewRecorder()
	d.receiver.handleRegisterDIDCommPeer(w, r)
	if w.Code >= 300 {
		t.Fatalf("an owner's own keys were answered %d %s", w.Code, w.Body)
	}
	if _, held, err := d.receiver.peerFor(d.senderAID); !held || err != nil {
		t.Fatalf("their keys are not held (%v)", err)
	}
	d.isNotTaken(t, "somebody who is no owner")
}

// A contact removed before it is told who we are is not told.
func TestARemovedContactIsNotToldWhoWeAre(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	d := newDoors(t)
	d.receiver.KeriDriver = nil
	d.anchored(t)
	did, asked, told := d.senderDID(t), 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/didcomm" {
			told++
			w.WriteHeader(http.StatusAccepted)
			return
		}
		asked++
		json.NewEncoder(w).Encode(did)
	}))
	defer srv.Close()
	ownerRecordsLocalPeer(t, d.receiver, srv.URL)
	d.isRemoved(t)
	replaceStore(t, d.receiver, isInTest{d.receiver.DataStore, d.receiverAID})
	if err := d.receiver.introduceOurselvesTo(d.senderAID, srv.URL+"/public/oobi/"+d.senderAID, map[string]any{"alias": "me"}); err == nil || asked == 0 {
		t.Errorf("introducing ourselves answered %v, having asked %d times", err, asked)
	}
	if _, held, err := d.receiver.peerFor(d.senderAID); held || told != 0 || err != nil {
		t.Errorf("keys held %v (%v), told %d times", held, err, told)
	}
}

type isInTest struct {
	store.Store
	aid string
}

func (i isInTest) GetIdentity() (*store.IdentityState, error) {
	return &store.IdentityState{AID: i.aid, PublicKey: fixtureKey}, nil
}
